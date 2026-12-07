// UV-PQ v1 envelope: hybrid-KEM multi-recipient encryption for messages,
// files, mail bodies, cloud objects and backups. See SPEC.md §6.
//
//   core    = header(Envelope, aeadSuite) | u8 flags | u8 chunkLog2 | short context | salt[32]
//   stanzas = u16 n | n × ( u16 kemSuite | kid[16] | bytes kemCt | bytes wrappedDek )
//   payload = chunks: u32 len | AEAD(chunk)   (STREAM: nonce = u88 counter || u8 last)
//
// coreHash = SHA3-256(core) is bound into every key derivation, so changing
// any core field (suite, flags, chunk size, context, salt) breaks decryption.
// Recipient stanzas are bound to the core but not to each other: that is
// what lets rewrap() rotate recipient keys without touching the payload.

import { Reader, UvPqError, Writer, contextBytes, decodeUtf8Strict, utf8 } from './encoding.ts';
import type { Policy } from './suites.ts';
import { AeadSuite, DEFAULT_POLICY, Kind, KemSuite, requireAead, requireKem } from './suites.ts';
import { aesGcmOpen, aesGcmSeal, hkdf, randomBytes, sha3_256, wipe } from './primitives.ts';
import { kemImpl } from './kem.ts';
import type { PublicKey, SecretKey } from './objects.ts';
import { parseSignature, readHeader, signInternal, verifyInternal, writeHeader } from './objects.ts';

export const CHUNK_LOG2 = 16; // 64 KiB
const MAX_RECIPIENTS = 1024;
const FLAG_SIGNED = 0x01;
const WRAP_INFO = utf8('UVPQ-v1-WRAP\0');
const PAYLOAD_INFO = utf8('UVPQ-v1-PAYLOAD\0');
const ZERO_NONCE = Buffer.alloc(12);
/** Envelope contexts are capped so that the seal signature context "uvpq-seal/" + context fits in 255 bytes. */
export const MAX_CONTEXT_BYTES = 245;

interface Core {
  aead: number;
  flags: number;
  chunkLog2: number;
  context: string;
  contextBytes: Buffer;
  salt: Buffer;
  bytes: Buffer;
  hash: Buffer;
}
interface Stanza {
  kemSuite: number;
  kid: Buffer;
  kemCt: Buffer;
  wrapped: Buffer;
}

function encodeCore(aead: number, flags: number, context: string, salt: Buffer): Core {
  const ctx = contextBytes(context, MAX_CONTEXT_BYTES);
  const bytes = writeHeader(new Writer(), Kind.Envelope, aead).u8(flags).u8(CHUNK_LOG2).short(ctx).raw(salt).done();
  return { aead, flags, chunkLog2: CHUNK_LOG2, context, contextBytes: ctx, salt, bytes, hash: sha3_256(bytes) };
}

function stanzaAad(coreHash: Buffer, kemSuite: number, kid: Buffer): Buffer {
  return new Writer().raw(coreHash).u16(kemSuite).raw(kid).done();
}

function wrapFor(core: Core, recipient: PublicKey, dek: Buffer): Stanza {
  if (recipient.kind !== Kind.KemPublicKey) throw new UvPqError('KEY', 'recipient is not a KEM public key');
  requireKem(DEFAULT_POLICY, recipient.suite);
  const { sharedSecret, ciphertext } = kemImpl(recipient.suite).encapsulate(recipient.key);
  const aad = stanzaAad(core.hash, recipient.suite, recipient.kid);
  const kek = hkdf(sharedSecret, core.hash, Buffer.concat([WRAP_INFO, aad.subarray(32)]), 32);
  // kek is single-use (fresh encapsulation), so a fixed nonce is safe.
  const wrapped = aesGcmSeal(kek, ZERO_NONCE, aad, dek);
  wipe(sharedSecret, kek);
  return { kemSuite: recipient.suite, kid: recipient.kid, kemCt: ciphertext, wrapped };
}

function unwrapWith(core: Core, s: Stanza, key: SecretKey): Buffer | null {
  if (s.kemSuite !== key.suite || !s.kid.equals(key.publicKey.kid)) return null;
  const ss = kemImpl(s.kemSuite).decapsulate(s.kemCt, key.key);
  const aad = stanzaAad(core.hash, s.kemSuite, s.kid);
  const kek = hkdf(ss, core.hash, Buffer.concat([WRAP_INFO, aad.subarray(32)]), 32);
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
  n.writeUInt32BE(counter, 7); // u88 big-endian counter; v1 caps it at 2^32-1
  n[11] = last ? 1 : 0;
  return n;
}

function payloadKey(dek: Buffer, core: Core): Buffer {
  return hkdf(dek, core.hash, PAYLOAD_INFO, 32);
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
}

export function seal(plaintext: Uint8Array, opts: SealOptions): Buffer {
  if (opts.recipients.length < 1 || opts.recipients.length > MAX_RECIPIENTS) throw new UvPqError('ENCODE', 'recipient count');
  const flags = opts.signer ? FLAG_SIGNED : 0;
  const core = encodeCore(AeadSuite.AES256GCM, flags, opts.context, randomBytes(32));
  const dek = randomBytes(32);
  const stanzas = opts.recipients.map((r) => wrapFor(core, r, dek));
  let body: Buffer = Buffer.from(plaintext);
  if (opts.signer) {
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
  const h = readHeader(r, Kind.Envelope);
  requireAead(policy, h.suite);
  const flags = r.u8();
  if ((flags & ~FLAG_SIGNED) !== 0) throw new UvPqError('DECODE', 'unknown envelope flags');
  const chunkLog2 = r.u8();
  if (chunkLog2 !== CHUNK_LOG2) throw new UvPqError('DECODE', 'unsupported chunk size');
  const ctxRaw = Buffer.from(r.short());
  if (ctxRaw.length > MAX_CONTEXT_BYTES) throw new UvPqError('DECODE', 'context too long');
  const context = decodeUtf8Strict(ctxRaw);
  const salt = r.raw(32);
  const coreBytes = raw.subarray(0, r.offset);
  const core: Core = { aead: h.suite, flags, chunkLog2, context, contextBytes: ctxRaw, salt, bytes: Buffer.from(coreBytes), hash: sha3_256(coreBytes) };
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
// data key that authenticates the first payload record (attack-lab F-02).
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
      if (dekOpensFirstRecord(p, dek)) return dek;
      wipe(dek);
    }
  }
  if (matched) throw new UvPqError('AUTH', 'payload authentication failed');
  throw new UvPqError('NO_KEY', 'no matching recipient key');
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
}

export function open(env: Uint8Array, opts: OpenOptions): Opened {
  const policy = opts.policy ?? DEFAULT_POLICY;
  const p = parse(env, policy);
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
  if (!signed) return { plaintext: body, context: p.core.context };
  const r = new Reader(body);
  const sigObj = r.bytes();
  const plaintext = r.rest();
  const parsedSig = parseSignature(sigObj, policy);
  const signer = (opts.signers ?? []).find((s) => s.kid.equals(parsedSig.kid) && s.suite === parsedSig.suite);
  if (!signer) throw new UvPqError('SIGNER_UNKNOWN', 'envelope signed by an unknown key');
  if (!verifyInternal(signer, sealSigContext(p.core.context), Buffer.concat([p.core.hash, plaintext]), sigObj, policy)) {
    throw new UvPqError('BAD_SIGNATURE', 'sender signature invalid');
  }
  return { plaintext, context: p.core.context, signer };
}

/** Key ids of the recipients (for key lookup and audits). */
export function recipients(env: Uint8Array, policy: Policy = DEFAULT_POLICY): { kemSuite: number; kid: Buffer }[] {
  return parse(env, policy).stanzas.map((s) => ({ kemSuite: s.kemSuite, kid: s.kid }));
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
 * Note: dropping a recipient here does not revoke data that recipient already copied.
 */
export function rewrap(env: Uint8Array, opts: RewrapOptions): Buffer {
  const policy = opts.policy ?? DEFAULT_POLICY;
  const p = parse(env, policy);
  const dek = recoverDek(p, opts.using);
  const removed = (opts.remove ?? []).map((k) => Buffer.from(k));
  const kept = p.stanzas.filter((s) => !removed.some((k) => k.equals(s.kid)));
  const added = (opts.add ?? []).filter((a) => !kept.some((s) => s.kid.equals(a.kid))).map((a) => wrapFor(p.core, a, dek));
  wipe(dek);
  const stanzas = [...kept, ...added];
  if (stanzas.length < 1 || stanzas.length > MAX_RECIPIENTS) throw new UvPqError('ENCODE', 'recipient count after rewrap');
  const w = new Writer().raw(p.core.bytes);
  encodeStanzas(w, stanzas);
  w.raw(p.raw.subarray(p.payloadOffset));
  return w.done();
}

export { KemSuite };
