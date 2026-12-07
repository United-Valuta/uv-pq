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
import { AeadSuite, DEFAULT_POLICY, Kind, KemSuite, MAGIC, requireAead, requireKem } from './suites.ts';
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

interface Core {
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

function encryptPayload(w: Writer, key: Buffer, data: Buffer): void {
  const size = 1 << CHUNK_LOG2;
  let i = 0;
  let off = 0;
  do {
    const end = Math.min(off + size, data.length);
    const last = end === data.length;
    w.bytes(aesGcmSeal(key, chunkNonce(i, last), Buffer.alloc(0), data.subarray(off, end)));
    off = end;
    i++;
  } while (off < data.length);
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

export function seal(plaintext: Uint8Array, opts: SealOptions): Buffer {
  if (opts.recipients.length < 1 || opts.recipients.length > MAX_RECIPIENTS) throw new UvPqError('ENCODE', 'recipient count');
  const version = opts.version ?? EnvelopeVersion.V2;
  if (version !== EnvelopeVersion.V1 && version !== EnvelopeVersion.V2) throw new UvPqError('ENCODE', 'unknown envelope version');
  const flags = opts.signer ? FLAG_SIGNED : 0;
  const dek = randomBytes(32);
  const core = encodeCore(version, AeadSuite.AES256GCM, flags, opts.context, randomBytes(32), dek);
  const stanzas = opts.recipients.map((r) => wrapFor(core, r, dek, DEFAULT_POLICY));
  let body: Buffer = Buffer.from(plaintext);
  if (opts.signer) {
    // coreHash covers the v2 commitment, so the signature binds the data key too.
    const sig = signInternal(opts.signer, sealSigContext(opts.context), Buffer.concat([core.hash, body]));
    body = new Writer().bytes(sig).raw(body).done();
  }
  const w = new Writer().raw(core.bytes);
  encodeStanzas(w, stanzas);
  const pk = payloadKey(dek, core);
  encryptPayload(w, pk, body);
  wipe(dek, pk);
  return w.done();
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
function recoverDek(p: Parsed, keys: SecretKey[]): Buffer {
  let matched = false;
  for (const k of keys) {
    if (k.kind !== Kind.KemSecretKey) continue;
    for (const s of p.stanzas) {
      if (s.kemSuite !== k.suite || !s.kid.equals(k.publicKey.kid)) continue;
      let dek: Buffer | null = null;
      try {
        dek = unwrapWith(p.core, s, k);
      } catch {
        dek = null; // e.g. low-order X25519 share in an injected stanza
      }
      if (!dek) continue;
      matched = true;
      if (dekMatchesCommitment(p.core, dek) && dekOpensFirstRecord(p, dek)) return dek;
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

function dekOpensFirstRecord(p: Parsed, dek: Buffer): boolean {
  const pk = payloadKey(dek, p.core);
  try {
    const r = new Reader(p.raw.subarray(p.payloadOffset));
    if (r.remaining() === 0) return false;
    const ct = r.bytes((1 << CHUNK_LOG2) + 16);
    aesGcmOpen(pk, chunkNonce(0, r.remaining() === 0), Buffer.alloc(0), ct);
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
  if (!p.core.contextBytes.equals(contextBytes(opts.context, MAX_CONTEXT_BYTES))) throw new UvPqError('CONTEXT', 'envelope context mismatch');
  const signed = (p.core.flags & FLAG_SIGNED) !== 0;
  const requireSignature = opts.requireSignature ?? (opts.signers ?? []).length > 0;
  if (requireSignature && !signed) throw new UvPqError('UNSIGNED', 'signature required');
  const dek = recoverDek(p, opts.keys);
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
  const dek = recoverDek(p, opts.using);
  const removed = (opts.remove ?? []).map((k) => Buffer.from(k));
  const kept = p.stanzas.filter((s) => !removed.some((k) => k.equals(s.kid)));
  const added = (opts.add ?? []).filter((a) => !kept.some((s) => s.kid.equals(a.kid))).map((a) => wrapFor(p.core, a, dek, policy));
  wipe(dek);
  const stanzas = [...kept, ...added];
  if (stanzas.length < 1 || stanzas.length > MAX_RECIPIENTS) throw new UvPqError('ENCODE', 'recipient count after rewrap');
  const w = new Writer().raw(p.core.bytes);
  encodeStanzas(w, stanzas);
  w.raw(p.raw.subarray(p.payloadOffset));
  return w.done();
}

export { KemSuite };
