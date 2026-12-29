// UV-PQ envelope: hybrid-KEM multi-recipient encryption for messages, files,
// mail bodies, cloud objects and backups. See SPEC.md §6 (v1) and §6.1 (v2).
//
//   core v1 = header(v=1, Envelope, aeadSuite) | u8 flags | u8 chunkLog2 | short context | salt[32]
//   core v2 = header(v=2, Envelope, aeadSuite) | u8 flags | u8 chunkLog2 | short context | salt[32] | commitment[32]
//   stanzas = u16 n | n × ( u16 kemSuite | kid[16] | bytes kemCt | bytes wrappedDek )
//   payload = chunks: u32 len | AEAD(chunk)   (STREAM: nonce = u88 counter || u8 last)
//
// coreHash = SHA3-256(core) is bound into every key derivation, so changing
// any core field (version, suite, flags, chunk size, context, salt, commitment)
// breaks decryption. Recipient stanzas are bound to the core but not to each
// other: that is what lets rewrap() rotate recipient keys without touching the payload.
//
// v2 adds a key commitment (attack-lab F-01): commitment = HKDF(DEK, SHA3-256(core
// without the commitment), "UVPQ-v2-COMMIT\0", 32). Every recipient (and rewrap)
// accepts a DEK only if it reproduces the commitment, so one envelope can never open
// to different plaintexts for different recipients. v2 is written by default.

import { Reader, UvPqError, Writer, contextBytes, decodeUtf8Strict, utf8 } from './encoding.ts';
import type { Policy } from './suites.ts';
import { ALL_SUITES, AeadSuite, DEFAULT_POLICY, Kind, KemSuite, MAGIC, requireAead, requireKem } from './suites.ts';
import { aesGcmOpen, aesGcmSeal, ctEqual, hkdf, randomBytes, sha3_256, wipe } from './primitives.ts';
import { kemImpl } from './kem.ts';
import type { PublicKey, SecretKey } from './objects.ts';
import { parseSignature, signInternal, verifyInternal } from './objects.ts';

export const CHUNK_LOG2 = 16; // 64 KiB
const MAX_RECIPIENTS = 1024;
const FLAG_SIGNED = 0x01;
/** Envelope format versions (header byte 5). v1 is not key-committing and is kept only for reading and legacy writers. */
export const EnvelopeVersion = { V1: 1, V2: 2 } as const;
export type EnvelopeVersionId = (typeof EnvelopeVersion)[keyof typeof EnvelopeVersion];
const LABELS: Record<number, { wrap: Buffer; payload: Buffer }> = {
  1: { wrap: utf8('UVPQ-v1-WRAP\0'), payload: utf8('UVPQ-v1-PAYLOAD\0') },
  2: { wrap: utf8('UVPQ-v2-WRAP\0'), payload: utf8('UVPQ-v2-PAYLOAD\0') },
};
const COMMIT_INFO = utf8('UVPQ-v2-COMMIT\0');
const COMMIT_BYTES = 32;
const ZERO_NONCE = Buffer.alloc(12);
/** Envelope contexts are capped so that the seal signature context "uvpq-seal/" + context fits in 255 bytes. */
export const MAX_CONTEXT_BYTES = 245;

export interface Core {
  version: number;
  aead: number;
  flags: number;
  chunkLog2: number;
  context: string;
  contextBytes: Buffer;
  salt: Buffer;
  /** v2 only: SHA3-256 of the core without the commitment, and the commitment itself. */
  preHash: Buffer | null;
  commitment: Buffer | null;
  bytes: Buffer;
  hash: Buffer;
}
interface Stanza {
  kemSuite: number;
  kid: Buffer;
  kemCt: Buffer;
  wrapped: Buffer;
}

function commitmentFor(dek: Buffer, preHash: Buffer): Buffer {
  return hkdf(dek, preHash, COMMIT_INFO, COMMIT_BYTES);
}

function encodeCore(version: number, aead: number, flags: number, context: string, salt: Buffer, dek: Buffer): Core {
  const ctx = contextBytes(context, MAX_CONTEXT_BYTES);
  const pre = new Writer().raw(MAGIC).u8(version).u8(Kind.Envelope).u16(aead).u8(flags).u8(CHUNK_LOG2).short(ctx).raw(salt).done();
  let preHash: Buffer | null = null;
  let commitment: Buffer | null = null;
  let bytes = pre;
  if (version === EnvelopeVersion.V2) {
    preHash = sha3_256(pre);
    commitment = commitmentFor(dek, preHash);
    bytes = Buffer.concat([pre, commitment]);
  }
  return { version, aead, flags, chunkLog2: CHUNK_LOG2, context, contextBytes: ctx, salt, preHash, commitment, bytes, hash: sha3_256(bytes) };
}

function stanzaAad(coreHash: Buffer, kemSuite: number, kid: Buffer): Buffer {
  return new Writer().raw(coreHash).u16(kemSuite).raw(kid).done();
}

function wrapFor(core: Core, recipient: PublicKey, dek: Buffer, policy: Policy): Stanza {
  if (recipient.kind !== Kind.KemPublicKey) throw new UvPqError('KEY', 'recipient is not a KEM public key');
  requireKem(policy, recipient.suite);
  const { sharedSecret, ciphertext } = kemImpl(recipient.suite).encapsulate(recipient.key);
  const aad = stanzaAad(core.hash, recipient.suite, recipient.kid);
  const kek = hkdf(sharedSecret, core.hash, Buffer.concat([LABELS[core.version].wrap, aad.subarray(32)]), 32);
  // kek is single-use (fresh encapsulation), so a fixed nonce is safe.
  const wrapped = aesGcmSeal(kek, ZERO_NONCE, aad, dek);
  wipe(sharedSecret, kek);
  return { kemSuite: recipient.suite, kid: recipient.kid, kemCt: ciphertext, wrapped };
}

function unwrapWith(core: Core, s: Stanza, key: SecretKey): Buffer | null {
  if (s.kemSuite !== key.suite || !s.kid.equals(key.publicKey.kid)) return null;
  const ss = kemImpl(s.kemSuite).decapsulate(s.kemCt, key.key);
  const aad = stanzaAad(core.hash, s.kemSuite, s.kid);
  const kek = hkdf(ss, core.hash, Buffer.concat([LABELS[core.version].wrap, aad.subarray(32)]), 32);
  try {
    return aesGcmOpen(kek, ZERO_NONCE, aad, s.wrapped);
  } catch {
    return null;
  } finally {
    wipe(ss, kek);
  }
}

function chunkNonce(counter: number, last: boolean): Buffer {
  const n = Buffer.alloc(12);
  n.writeUInt32BE(counter, 7); // u88 big-endian counter; capped at 2^32-1
  n[11] = last ? 1 : 0;
  return n;
}

function payloadKey(dek: Buffer, core: Core): Buffer {
  return hkdf(dek, core.hash, LABELS[core.version].payload, 32);
}

function encodeStanzas(w: Writer, stanzas: Stanza[]): void {
  w.u16(stanzas.length);
  for (const s of stanzas) w.u16(s.kemSuite).raw(s.kid).bytes(s.kemCt).bytes(s.wrapped);
}

const CHUNK = 1 << CHUNK_LOG2;
const RECORD_MAX = CHUNK + 16;
const EMPTY = Buffer.alloc(0);
/** The chunk counter is written as u32 inside the u88 STREAM counter field. */
const MAX_CHUNKS = 0x1_0000_0000;

/**
 * STREAM payload writer (SPEC §6). Holds at most one 64 KiB chunk and emits a record only once it
 * knows whether more data follows, so the record layout depends only on the total plaintext, never
 * on how it was split into update() calls. seal() and sealStream() both use it: the in-memory and
 * streamed envelopes are byte-identical by construction.
 */
class PayloadSealer {
  private readonly key: Buffer;
  private readonly stage = Buffer.alloc(CHUNK);
  private fill = 0;
  private i = 0;
  private finished = false;
  constructor(key: Buffer) {
    this.key = key;
  }
  private record(data: Buffer, last: boolean): Buffer {
    if (this.i >= MAX_CHUNKS) throw new UvPqError('ENCODE', 'too many chunks');
    return new Writer().bytes(aesGcmSeal(this.key, chunkNonce(this.i++, last), EMPTY, data)).done();
  }
  /** Adds plaintext; returns the records (u32 len || AEAD) that are now final. */
  update(data: Uint8Array): Buffer[] {
    if (this.finished) throw new UvPqError('ENCODE', 'payload already finished');
    const out: Buffer[] = [];
    let pos = 0;
    while (pos < data.length) {
      // A full stage is a non-final chunk only once we know more plaintext follows.
      if (this.fill === CHUNK) {
        out.push(this.record(this.stage, false));
        this.fill = 0;
      }
      const n = Math.min(CHUNK - this.fill, data.length - pos);
      this.stage.set(data.subarray(pos, pos + n), this.fill);
      this.fill += n;
      pos += n;
    }
    return out;
  }
  /** The final record (an empty plaintext is one empty final chunk). */
  final(): Buffer {
    if (this.finished) throw new UvPqError('ENCODE', 'payload already finished');
    this.finished = true;
    const r = this.record(this.stage.subarray(0, this.fill), true);
    wipe(this.stage);
    return r;
  }
}

export interface SealOptions {
  /** Application context, e.g. "uvchat/attachment", "uv-mail/body", "uv-backup/archive". Max 245 bytes (UTF-8). */
  context: string;
  recipients: PublicKey[];
  /** Optional sender signature (sign-then-encrypt; the signature is hidden inside the ciphertext). */
  signer?: SecretKey;
  /**
   * Envelope format. Default 2 (key-committing, SPEC §6.1).
   * @deprecated Passing 1 writes a legacy, NOT key-committing v1 envelope (attack-lab F-01); use it only for
   * peers that cannot read v2 yet. Reading v1 stays supported.
   */
  version?: EnvelopeVersionId;
}

/**
 * Internal: an envelope whose core and stanzas are fixed (DEK, salt and KEM encapsulations drawn).
 * seal() and sealStream() are prepareSeal() followed by sealPrepared() / sealStreamPrepared().
 * Not exported from the package index; tests use it to show both paths give identical bytes.
 */
export interface PreparedSeal {
  core: Core;
  header: Buffer;
  dek: Buffer;
  context: string;
  signer?: SecretKey;
}

export function prepareSeal(opts: SealOptions): PreparedSeal {
  if (opts.recipients.length < 1 || opts.recipients.length > MAX_RECIPIENTS) throw new UvPqError('ENCODE', 'recipient count');
  const version = opts.version ?? EnvelopeVersion.V2;
  if (version !== EnvelopeVersion.V1 && version !== EnvelopeVersion.V2) throw new UvPqError('ENCODE', 'unknown envelope version');
  const flags = opts.signer ? FLAG_SIGNED : 0;
  const dek = randomBytes(32);
  const core = encodeCore(version, AeadSuite.AES256GCM, flags, opts.context, randomBytes(32), dek);
  const stanzas = opts.recipients.map((r) => wrapFor(core, r, dek, ALL_SUITES));
  const w = new Writer().raw(core.bytes);
  encodeStanzas(w, stanzas);
  return { core, header: w.done(), dek, context: opts.context, signer: opts.signer };
}

export function sealPrepared(s: PreparedSeal, plaintext: Uint8Array): Buffer {
  let body: Buffer = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength);
  if (s.signer) {
    // coreHash covers the v2 commitment, so the signature binds the data key too.
    const sig = signInternal(s.signer, sealSigContext(s.context), Buffer.concat([s.core.hash, body]));
    body = new Writer().bytes(sig).raw(body).done();
  }
  const pk = payloadKey(s.dek, s.core);
  try {
    const sealer = new PayloadSealer(pk);
    const parts: Buffer[] = [s.header];
    for (const r of sealer.update(body)) parts.push(r);
    parts.push(sealer.final());
    return Buffer.concat(parts);
  } finally {
    wipe(pk);
  }
}

export function seal(plaintext: Uint8Array, opts: SealOptions): Buffer {
  const s = prepareSeal(opts);
  try {
    return sealPrepared(s, plaintext);
  } finally {
    wipe(s.dek);
  }
}

/** Options for sealStream: always envelope v2 (key-committing), never signed. */
export interface StreamSealOptions {
  /** Application context, e.g. "uv-mail/backup". Max 245 bytes (UTF-8). */
  context: string;
  recipients: PublicKey[];
}

/** Any byte source: a Node Readable, an async generator, or an array of chunks. */
export type ByteSource = AsyncIterable<Uint8Array> | Iterable<Uint8Array>;

/**
 * Streaming seal (SPEC §6.2): yields the envelope header, then one record per 64 KiB chunk.
 * The concatenated output is byte-for-byte what seal() writes for the same plaintext (v2, unsigned)
 * and memory stays bounded by one chunk plus the size of the source's own pieces.
 * Signing is not offered: sign-then-encrypt places the signature over the whole plaintext before it.
 */
export async function* sealStream(source: ByteSource, opts: StreamSealOptions): AsyncGenerator<Buffer, void, undefined> {
  const o = opts as SealOptions;
  if (o.signer) throw new UvPqError('ENCODE', 'sealStream does not sign (the signature precedes the plaintext); use seal()');
  if (o.version !== undefined && o.version !== EnvelopeVersion.V2) throw new UvPqError('ENCODE', 'sealStream writes envelope v2 only');
  const s = prepareSeal({ context: opts.context, recipients: opts.recipients });
  try {
    yield* sealStreamPrepared(s, source);
  } finally {
    wipe(s.dek);
  }
}

export async function* sealStreamPrepared(s: PreparedSeal, source: ByteSource): AsyncGenerator<Buffer, void, undefined> {
  if (s.signer) throw new UvPqError('ENCODE', 'sealStream does not sign; use seal()');
  const pk = payloadKey(s.dek, s.core);
  try {
    yield s.header;
    const sealer = new PayloadSealer(pk);
    for await (const piece of source) {
      if (!(piece instanceof Uint8Array)) throw new UvPqError('ENCODE', 'source must yield bytes');
      for (const r of sealer.update(piece)) yield r;
    }
    yield sealer.final();
  } finally {
    wipe(pk);
  }
}

const sealSigContext = (context: string): string => `uvpq-seal/${context}`;

interface Parsed {
  core: Core;
  stanzas: Stanza[];
  payloadOffset: number;
  raw: Buffer;
}

function parse(env: Uint8Array, policy: Policy): Parsed {
  const raw = Buffer.from(env);
  const r = new Reader(raw);
  if (!r.raw(4).equals(MAGIC)) throw new UvPqError('DECODE', 'not a UV-PQ object');
  const version = r.u8();
  if (version !== EnvelopeVersion.V1 && version !== EnvelopeVersion.V2) throw new UvPqError('VERSION', `unsupported envelope version ${version}`);
  const kind = r.u8();
  if (kind !== Kind.Envelope) throw new UvPqError('DECODE', `expected kind 0x${Kind.Envelope.toString(16)}, got 0x${kind.toString(16)}`);
  const aead = r.u16();
  requireAead(policy, aead);
  const flags = r.u8();
  if ((flags & ~FLAG_SIGNED) !== 0) throw new UvPqError('DECODE', 'unknown envelope flags');
  const chunkLog2 = r.u8();
  if (chunkLog2 !== CHUNK_LOG2) throw new UvPqError('DECODE', 'unsupported chunk size');
  const ctxRaw = Buffer.from(r.short());
  if (ctxRaw.length > MAX_CONTEXT_BYTES) throw new UvPqError('DECODE', 'context too long');
  const context = decodeUtf8Strict(ctxRaw);
  const salt = Buffer.from(r.raw(32));
  let preHash: Buffer | null = null;
  let commitment: Buffer | null = null;
  if (version === EnvelopeVersion.V2) {
    preHash = sha3_256(raw.subarray(0, r.offset));
    commitment = Buffer.from(r.raw(COMMIT_BYTES));
  }
  const coreBytes = Buffer.from(raw.subarray(0, r.offset));
  const core: Core = { version, aead, flags, chunkLog2, context, contextBytes: ctxRaw, salt, preHash, commitment, bytes: coreBytes, hash: sha3_256(coreBytes) };
  const n = r.u16();
  if (n < 1 || n > MAX_RECIPIENTS) throw new UvPqError('DECODE', 'recipient count');
  const stanzas: Stanza[] = [];
  for (let i = 0; i < n; i++) {
    const kemSuite = r.u16();
    requireKem(policy, kemSuite);
    const kid = r.raw(16);
    const ctBytes = kemImpl(kemSuite).ciphertextBytes;
    const kemCt = r.bytes(ctBytes);
    const wrapped = r.bytes(48);
    if (kemCt.length !== ctBytes || wrapped.length !== 48) throw new UvPqError('DECODE', 'stanza size');
    stanzas.push({ kemSuite, kid, kemCt, wrapped });
  }
  return { core, stanzas, payloadOffset: r.offset, raw };
}

// Stanzas are not authenticated as a set (SPEC §6), so a stanza for our kid may have been
// injected by someone with write access to the stored envelope. Try every stanza that
// matches one of our keys, skip any that fails to decapsulate/unwrap, and accept only a
// data key that (v2) reproduces the key commitment and authenticates the first payload
// record (attack-lab F-01, F-02). The commitment is checked before any payload byte is used.
// Pre-audit 2026-12-29 (C-F4): an injected envelope may carry up to MAX_RECIPIENTS stanzas under our kid,
// each costing a decapsulation. At most MAX_DECAP_ATTEMPTS are tried per call; beyond that the open fails AUTH.
export const MAX_DECAP_ATTEMPTS = 8;

function recoverDek(core: Core, stanzas: Stanza[], keys: SecretKey[], first: FirstRecord | null): Buffer {
  let matched = false;
  let attempts = 0;
  for (const k of keys) {
    if (k.kind !== Kind.KemSecretKey) continue;
    for (const s of stanzas) {
      if (s.kemSuite !== k.suite || !s.kid.equals(k.publicKey.kid)) continue;
      if (++attempts > MAX_DECAP_ATTEMPTS) throw new UvPqError('AUTH', 'too many stanzas for the given keys');
      let dek: Buffer | null = null;
      try {
        dek = unwrapWith(core, s, k);
      } catch {
        dek = null; // e.g. low-order X25519 share in an injected stanza
      }
      if (!dek) continue;
      matched = true;
      if (dekMatchesCommitment(core, dek) && dekOpensFirstRecord(core, dek, first)) return dek;
      wipe(dek);
    }
  }
  if (matched) throw new UvPqError('AUTH', 'payload authentication failed');
  throw new UvPqError('NO_KEY', 'no matching recipient key');
}

function dekMatchesCommitment(core: Core, dek: Buffer): boolean {
  if (core.version !== EnvelopeVersion.V2) return true; // v1: no commitment (SPEC §6, not key-committing)
  if (dek.length !== 32) return false;
  const c = commitmentFor(dek, core.preHash!);
  try {
    return ctEqual(c, core.commitment!);
  } finally {
    wipe(c);
  }
}

/** The first payload record and whether it is the last one; null if absent or malformed. */
interface FirstRecord {
  ct: Buffer;
  last: boolean;
}

function firstRecordOf(p: Parsed): FirstRecord | null {
  try {
    const r = new Reader(p.raw.subarray(p.payloadOffset));
    if (r.remaining() === 0) return null;
    const ct = r.bytes(RECORD_MAX);
    return { ct, last: r.remaining() === 0 };
  } catch {
    return null;
  }
}

function dekOpensFirstRecord(core: Core, dek: Buffer, first: FirstRecord | null): boolean {
  if (!first) return false;
  const pk = payloadKey(dek, core);
  try {
    aesGcmOpen(pk, chunkNonce(0, first.last), EMPTY, first.ct);
    return true;
  } catch {
    return false;
  } finally {
    wipe(pk);
  }
}

function decryptPayload(p: Parsed, key: Buffer): Buffer {
  const r = new Reader(p.raw.subarray(p.payloadOffset));
  const size = 1 << CHUNK_LOG2;
  const out: Buffer[] = [];
  for (let i = 0; ; i++) {
    if (r.remaining() === 0) throw new UvPqError('TRUNCATED', 'payload ended before final chunk');
    if (i > 0xffffffff) throw new UvPqError('DECODE', 'too many chunks');
    const ct = r.bytes(size + 16);
    // Try "last" first only when this is the final record in the buffer.
    const isLastRecord = r.remaining() === 0;
    const pt = aesGcmOpen(key, chunkNonce(i, isLastRecord), Buffer.alloc(0), ct);
    if (!isLastRecord && pt.length !== size) throw new UvPqError('DECODE', 'short non-final chunk');
    out.push(pt);
    if (isLastRecord) break;
  }
  return Buffer.concat(out);
}

export interface OpenOptions {
  /** The context the caller expects. Any other context is refused. */
  context: string;
  keys: SecretKey[];
  /** Known sender keys. Required if the envelope is signed. */
  signers?: PublicKey[];
  /**
   * Refuse unsigned envelopes. Defaults to true when `signers` is non-empty: naming the
   * expected senders means "only accept it from them" (attack-lab F-04a). Pass false
   * explicitly to accept both signed (by a listed signer) and unsigned envelopes.
   */
  requireSignature?: boolean;
  /**
   * Accept legacy v1 envelopes, which are NOT key-committing (attack-lab F-01). Default false:
   * the sender chooses the version, so accepting v1 by default would let a sender pick the weaker
   * format (red team U1, 2026-12-16). Set true only to read archived v1 data, then re-seal as v2.
   */
  allowV1?: boolean;
  policy?: Policy;
}

export interface Opened {
  plaintext: Buffer;
  context: string;
  signer?: PublicKey;
  /** Envelope format version that was opened (1 = legacy, not key-committing). */
  version: EnvelopeVersionId;
}

export function open(env: Uint8Array, opts: OpenOptions): Opened {
  const policy = opts.policy ?? DEFAULT_POLICY;
  const p = parse(env, policy);
  const version = p.core.version as EnvelopeVersionId;
  if (version === EnvelopeVersion.V1 && opts.allowV1 !== true) {
    throw new UvPqError('VERSION', 'envelope v1 is not key-committing; refused unless allowV1 is set');
  }
  if (!p.core.contextBytes.equals(contextBytes(opts.context, MAX_CONTEXT_BYTES))) throw new UvPqError('CONTEXT', 'envelope context mismatch');
  const signed = (p.core.flags & FLAG_SIGNED) !== 0;
  const requireSignature = opts.requireSignature ?? (opts.signers ?? []).length > 0;
  if (requireSignature && !signed) throw new UvPqError('UNSIGNED', 'signature required');
  const dek = recoverDek(p.core, p.stanzas, opts.keys, firstRecordOf(p));
  const pk = payloadKey(dek, p.core);
  let body: Buffer;
  try {
    body = decryptPayload(p, pk);
  } finally {
    wipe(dek, pk);
  }
  if (!signed) return { plaintext: body, context: p.core.context, version };
  const r = new Reader(body);
  const sigObj = r.bytes();
  const plaintext = r.rest();
  const parsedSig = parseSignature(sigObj, policy);
  const signer = (opts.signers ?? []).find((s) => s.kid.equals(parsedSig.kid) && s.suite === parsedSig.suite);
  if (!signer) throw new UvPqError('SIGNER_UNKNOWN', 'envelope signed by an unknown key');
  if (!verifyInternal(signer, sealSigContext(p.core.context), Buffer.concat([p.core.hash, plaintext]), sigObj, policy)) {
    throw new UvPqError('BAD_SIGNATURE', 'sender signature invalid');
  }
  return { plaintext, context: p.core.context, signer, version };
}

/** Upper bound for one stanza's kemCt when reading a header from a stream (parse() then checks the exact size). */
// Pre-audit 2026-12-29: was 4096; now the largest ciphertext of any suite (0x0004: 23 361 bytes) so the stream reader and
// the in-memory parser refuse the same inputs with the same code (the exact size and the suite are checked in parse).
const STREAM_KEM_CT_MAX = 23_361;

/**
 * Pull-based reader over a ByteSource with one-record lookahead (needed to know which record is last).
 * Pieces are queued and copied once per read, so tiny source pieces cost linear time.
 */
class StreamReader {
  private readonly it: AsyncIterator<Uint8Array> | Iterator<Uint8Array>;
  private q: Buffer[] = [];
  private qi = 0; // index of the first unconsumed piece
  private headOff = 0; // bytes consumed from q[qi]
  private queued = 0;
  private ended = false;
  constructor(source: ByteSource) {
    const s = source as AsyncIterable<Uint8Array> & Iterable<Uint8Array>;
    this.it = typeof s[Symbol.asyncIterator] === 'function' ? s[Symbol.asyncIterator]() : s[Symbol.iterator]();
  }
  private async more(): Promise<boolean> {
    if (this.ended) return false;
    const r = await this.it.next();
    if (r.done) {
      this.ended = true;
      return false;
    }
    if (!(r.value instanceof Uint8Array)) throw new UvPqError('DECODE', 'source must yield bytes');
    if (r.value.byteLength > 0) {
      this.q.push(Buffer.from(r.value.buffer, r.value.byteOffset, r.value.byteLength));
      this.queued += r.value.byteLength;
    }
    return true;
  }
  private dropHead(): void {
    this.qi++;
    this.headOff = 0;
    if (this.qi > 1024 && this.qi * 2 > this.q.length) {
      this.q = this.q.slice(this.qi);
      this.qi = 0;
    }
  }
  async read(n: number): Promise<Buffer> {
    while (this.queued < n) {
      if (!(await this.more())) throw new UvPqError('DECODE', 'truncated');
    }
    this.queued -= n;
    if (n === 0) return EMPTY;
    const head = this.q[this.qi];
    if (head.length - this.headOff >= n) {
      const v = head.subarray(this.headOff, this.headOff + n);
      this.headOff += n;
      if (this.headOff === head.length) this.dropHead();
      return v;
    }
    const out = Buffer.allocUnsafe(n);
    let w = 0;
    while (w < n) {
      const h = this.q[this.qi];
      const k = Math.min(h.length - this.headOff, n - w);
      h.copy(out, w, this.headOff, this.headOff + k);
      w += k;
      this.headOff += k;
      if (this.headOff === h.length) this.dropHead();
    }
    return out;
  }
  async atEnd(): Promise<boolean> {
    while (this.queued === 0) {
      if (!(await this.more())) return true;
    }
    return false;
  }
  async close(): Promise<void> {
    if (!this.ended) {
      this.ended = true;
      await this.it.return?.();
    }
  }
}

/** Reads exactly the core and stanza section; parse() then applies every check open() applies. */
async function readHeader(src: StreamReader): Promise<Buffer> {
  const parts: Buffer[] = [];
  const take = async (n: number): Promise<Buffer> => {
    const b = await src.read(n);
    parts.push(b);
    return b;
  };
  const fixed = await take(10); // magic, version, kind, aead, flags, chunkLog2
  if (!fixed.subarray(0, 4).equals(MAGIC)) throw new UvPqError('DECODE', 'not a UV-PQ object');
  if (fixed[4] !== EnvelopeVersion.V2) {
    throw new UvPqError('VERSION', fixed[4] === EnvelopeVersion.V1 ? 'openStream requires envelope v2 (key-committing); use open() for v1' : `unsupported envelope version ${fixed[4]}`);
  }
  const ctxLen = (await take(1))[0];
  await take(ctxLen + 32 + COMMIT_BYTES); // context, salt, commitment
  const n = (await take(2)).readUInt16BE(0);
  if (n < 1 || n > MAX_RECIPIENTS) throw new UvPqError('DECODE', 'recipient count');
  for (let i = 0; i < n; i++) {
    await take(2 + 16); // kemSuite, kid
    const ctLen = (await take(4)).readUInt32BE(0);
    if (ctLen > STREAM_KEM_CT_MAX) throw new UvPqError('DECODE', 'field too large');
    await take(ctLen);
    const wLen = (await take(4)).readUInt32BE(0);
    if (wLen > 48) throw new UvPqError('DECODE', 'field too large');
    await take(wLen);
  }
  return Buffer.concat(parts);
}

/** Next payload record, or null at the end of the input. The record is last iff no byte follows it. */
async function readRecord(src: StreamReader): Promise<FirstRecord | null> {
  if (await src.atEnd()) return null;
  const n = (await src.read(4)).readUInt32BE(0);
  if (n > RECORD_MAX) throw new UvPqError('DECODE', 'field too large');
  const ct = await src.read(n);
  return { ct, last: await src.atEnd() };
}

/**
 * Streaming open (SPEC §6.2) of a v2, unsigned envelope. Yields plaintext chunk by chunk, each only
 * after its record authenticated; memory stays bounded by one record plus the source's own pieces.
 * Same checks and error codes as open(): truncation, reordering, dropped or appended records all
 * throw. Because chunks are released before the end is seen, a consumer MUST treat the output as
 * untrusted until the generator has finished without throwing (write to a temporary file and
 * rename on success, as openFile() does). Signed envelopes are refused: the sender signature covers
 * the whole plaintext and could only be checked after releasing it (use open()).
 */
export async function* openStream(source: ByteSource, opts: OpenOptions): AsyncGenerator<Buffer, void, undefined> {
  const policy = opts.policy ?? DEFAULT_POLICY;
  const src = new StreamReader(source);
  try {
    const p = parse(await readHeader(src), policy);
    if (!p.core.contextBytes.equals(contextBytes(opts.context, MAX_CONTEXT_BYTES))) throw new UvPqError('CONTEXT', 'envelope context mismatch');
    const signed = (p.core.flags & FLAG_SIGNED) !== 0;
    const requireSignature = opts.requireSignature ?? (opts.signers ?? []).length > 0;
    if (requireSignature && !signed) throw new UvPqError('UNSIGNED', 'signature required');
    if (signed) throw new UvPqError('DECODE', 'openStream cannot verify a sender signature before releasing plaintext; use open()');
    let first: FirstRecord | null;
    try {
      first = await readRecord(src);
    } catch (e) {
      // Same outcome as open(): a malformed first record means no candidate DEK authenticates.
      if (e instanceof UvPqError && e.code === 'DECODE') first = null;
      else throw e;
    }
    const dek = recoverDek(p.core, p.stanzas, opts.keys, first);
    const pk = payloadKey(dek, p.core);
    wipe(dek);
    try {
      let rec = first!;
      for (let i = 0; ; i++) {
        if (i >= MAX_CHUNKS) throw new UvPqError('DECODE', 'too many chunks');
        const pt = aesGcmOpen(pk, chunkNonce(i, rec.last), EMPTY, rec.ct);
        if (!rec.last && pt.length !== CHUNK) throw new UvPqError('DECODE', 'short non-final chunk');
        yield pt;
        if (rec.last) return;
        const next = await readRecord(src);
        if (!next) throw new UvPqError('TRUNCATED', 'payload ended before final chunk');
        rec = next;
      }
    } finally {
      wipe(pk);
    }
  } finally {
    await src.close();
  }
}

/** Key ids of the recipients (for key lookup and audits). */
export function recipients(env: Uint8Array, policy: Policy = DEFAULT_POLICY): { kemSuite: number; kid: Buffer }[] {
  return parse(env, policy).stanzas.map((s) => ({ kemSuite: s.kemSuite, kid: s.kid }));
}

/** Envelope format version (1 = legacy, not key-committing; 2 = key-committing). Parses the whole stanza section. */
export function envelopeVersion(env: Uint8Array, policy: Policy = DEFAULT_POLICY): EnvelopeVersionId {
  return parse(env, policy).core.version as EnvelopeVersionId;
}

export interface RewrapOptions {
  /** A key that can currently open the envelope. */
  using: SecretKey[];
  add?: PublicKey[];
  /** kids to drop (e.g. the retired key). */
  remove?: Buffer[];
  policy?: Policy;
}

/**
 * Key rotation / migration without re-encrypting the payload: recovers the
 * data key, then rebuilds only the recipient stanzas. Used to move stored
 * objects and backups to new keys (or to a stronger KEM suite later).
 * The envelope version is kept: a v1 envelope stays v1 (moving it to v2 needs open + seal,
 * because the v2 core and payload key differ).
 * Note: dropping a recipient here does not revoke data that recipient already copied.
 */
export function rewrap(env: Uint8Array, opts: RewrapOptions): Buffer {
  const policy = opts.policy ?? DEFAULT_POLICY;
  const p = parse(env, policy);
  const dek = recoverDek(p.core, p.stanzas, opts.using, firstRecordOf(p));
  const removed = (opts.remove ?? []).map((k) => Buffer.from(k));
  // Pre-audit 2026-12-29: stanzas are unauthenticated (SPEC §6); an existing stanza under an added kid may be injected.
  // Drop it and wrap fresh, once per added kid.
  const add = (opts.add ?? []).filter((a, i, all) => all.findIndex((b) => Buffer.from(b.kid).equals(Buffer.from(a.kid))) === i);
  const kept = p.stanzas.filter((s) => !removed.some((k) => k.equals(s.kid)) && !add.some((a) => s.kid.equals(a.kid)));
  const added = add.map((a) => wrapFor(p.core, a, dek, policy));
  wipe(dek);
  const stanzas = [...kept, ...added];
  if (stanzas.length < 1 || stanzas.length > MAX_RECIPIENTS) throw new UvPqError('ENCODE', 'recipient count after rewrap');
  const w = new Writer().raw(p.core.bytes);
  encodeStanzas(w, stanzas);
  w.raw(p.raw.subarray(p.payloadOffset));
  return w.done();
}

export { KemSuite };
