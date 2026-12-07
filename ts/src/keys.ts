// Key management: protected secret keys at rest, rotation statements, keyrings.
// See SPEC.md §7 and §8.

import * as nc from 'node:crypto';
import { Reader, UvPqError, Writer, contextBytes, decodeUtf8Strict, utf8 } from './encoding.ts';
import type { Policy } from './suites.ts';
import { AeadSuite, DEFAULT_POLICY, Kind, requireAead, requireSig } from './suites.ts';
import { aesGcmOpen, aesGcmSeal, hkdf, randomBytes, wipe } from './primitives.ts';
import type { PublicKey, SecretKey } from './objects.ts';
import { decodePublicKey, decodeSecretKey, encodePublicKey, encodeSecretKey, parseSignature, readHeader, signInternal, verifyInternal, writeHeader } from './objects.ts';

// ---- protected secret keys -------------------------------------------------

const PROTECT_INFO = utf8('UVPQ-v1-PROTECT\0');
export const ProtectMethod = { Kek: 1, Argon2id: 2 } as const;

export interface Argon2Params {
  memoryKiB: number;
  passes: number;
  parallelism: number;
}
/** OWASP-style interactive minimum; servers should raise memoryKiB. */
export const DEFAULT_ARGON2: Argon2Params = { memoryKiB: 64 * 1024, passes: 3, parallelism: 1 };
const ARGON2_MIN: Argon2Params = { memoryKiB: 19 * 1024, passes: 2, parallelism: 1 };
// Upper bounds: parameters are read from the blob before its tag can be checked, so they cap
// the work a crafted blob can force (attack-lab F-09). Same range in every implementation.
const ARGON2_MAX: Argon2Params = { memoryKiB: 1024 * 1024, passes: 10, parallelism: 8 };

function argon2InRange(p: Argon2Params): boolean {
  const ok = (v: number, lo: number, hi: number) => Number.isInteger(v) && v >= lo && v <= hi;
  return ok(p.memoryKiB, ARGON2_MIN.memoryKiB, ARGON2_MAX.memoryKiB) && ok(p.passes, ARGON2_MIN.passes, ARGON2_MAX.passes) &&
    ok(p.parallelism, ARGON2_MIN.parallelism, ARGON2_MAX.parallelism);
}

function argon2(pass: Uint8Array, salt: Uint8Array, p: Argon2Params): Buffer {
  return Buffer.from(nc.argon2Sync('argon2id', {
    message: pass, nonce: salt, parallelism: p.parallelism, tagLength: 32, memory: p.memoryKiB, passes: p.passes,
  }));
}

export type Protector = { kek: Uint8Array } | { passphrase: string; argon2?: Argon2Params };

/**
 * Encrypt a secret key for storage. `kek` = 32 bytes from a KMS/HSM/OS keystore
 * (preferred for servers), or a passphrase (Argon2id) for people.
 */
export function protectSecretKey(sk: SecretKey, protector: Protector, label = ''): Buffer {
  const w = writeHeader(new Writer(), Kind.ProtectedSecretKey, AeadSuite.AES256GCM);
  let key: Buffer;
  if ('kek' in protector) {
    if (protector.kek.length !== 32) throw new UvPqError('KEY', 'KEK must be 32 bytes');
    const salt = randomBytes(32);
    w.u8(ProtectMethod.Kek).raw(salt);
    key = hkdf(protector.kek, salt, PROTECT_INFO, 32);
  } else {
    const p = protector.argon2 ?? DEFAULT_ARGON2;
    if (!argon2InRange(p)) throw new UvPqError('POLICY', 'Argon2id parameters out of range');
    const salt = randomBytes(16);
    w.u8(ProtectMethod.Argon2id).u32(p.memoryKiB).u32(p.passes).u32(p.parallelism).raw(salt);
    key = argon2(utf8(protector.passphrase), salt, p);
  }
  w.short(contextBytes(label));
  const nonce = randomBytes(12);
  w.raw(nonce);
  const aad = w.done();
  const pt = encodeSecretKey(sk);
  const ct = aesGcmSeal(key, nonce, aad, pt);
  wipe(key, pt);
  return Buffer.concat([aad, new Writer().bytes(ct).done()]);
}

export function unprotectSecretKey(blob: Uint8Array, protector: Protector, kind: SecretKey['kind'], policy: Policy = DEFAULT_POLICY): { key: SecretKey; label: string } {
  const r = new Reader(blob);
  const h = readHeader(r, Kind.ProtectedSecretKey);
  requireAead(policy, h.suite);
  const method = r.u8();
  let key: Buffer;
  if (method === ProtectMethod.Kek) {
    if (!('kek' in protector)) throw new UvPqError('KEY', 'blob needs a KEK');
    if (protector.kek.length !== 32) throw new UvPqError('KEY', 'KEK must be 32 bytes');
    key = hkdf(protector.kek, r.raw(32), PROTECT_INFO, 32);
  } else if (method === ProtectMethod.Argon2id) {
    if (!('passphrase' in protector)) throw new UvPqError('KEY', 'blob needs a passphrase');
    const p: Argon2Params = { memoryKiB: r.u32(), passes: r.u32(), parallelism: r.u32() };
    if (!argon2InRange(p)) throw new UvPqError('POLICY', 'Argon2id parameters out of range');
    key = argon2(utf8(protector.passphrase), r.raw(16), p);
  } else {
    throw new UvPqError('DECODE', 'unknown protection method');
  }
  const label = decodeUtf8Strict(r.short());
  const nonce = r.raw(12);
  const aad = Buffer.from(blob).subarray(0, r.offset);
  const ct = r.bytes();
  r.end();
  const pt = aesGcmOpen(key, nonce, aad, ct);
  wipe(key);
  try {
    return { key: decodeSecretKey(pt, kind, policy), label };
  } finally {
    wipe(pt);
  }
}

// ---- rotation statements ----------------------------------------------------

export const RotationReason = { Scheduled: 1, Compromise: 2, SuiteMigration: 3 } as const;
const ROTATION_CTX = 'uvpq-rotation';

export interface Rotation {
  oldKey: PublicKey;
  newKey: PublicKey;
  issuedAtMs: bigint;
  /** After this moment the old key is decrypt-only/verify-only history; never used for new data. */
  oldKeyNotAfterMs: bigint;
  reason: number;
  authorityKid: Buffer;
}

function rotationTbs(oldEnc: Buffer, newEnc: Buffer, issuedAtMs: bigint, notAfter: bigint, reason: number): Buffer {
  return new Writer().bytes(oldEnc).bytes(newEnc).u64(issuedAtMs).u64(notAfter).u8(reason).done();
}

/**
 * A signed statement "key A is replaced by key B", issued by an authority
 * (identity) signing key. If the new key is itself a signing key it must
 * also sign the statement (proof of possession).
 */
export function issueRotation(args: {
  authority: SecretKey;
  oldKey: PublicKey;
  newKey: PublicKey;
  newSecret?: SecretKey;
  issuedAtMs: bigint;
  oldKeyNotAfterMs: bigint;
  reason: number;
}): Buffer {
  if (args.oldKey.kind !== args.newKey.kind) throw new UvPqError('KEY', 'old/new key kind differ');
  if (!Object.values(RotationReason).includes(args.reason as 1 | 2 | 3)) throw new UvPqError('ENCODE', 'reason');
  if (args.oldKeyNotAfterMs < args.issuedAtMs) throw new UvPqError('ENCODE', 'oldKeyNotAfterMs before issuedAtMs');
  const oldEnc = encodePublicKey(args.oldKey);
  const newEnc = encodePublicKey(args.newKey);
  const tbs = rotationTbs(oldEnc, newEnc, args.issuedAtMs, args.oldKeyNotAfterMs, args.reason);
  const authSig = signInternal(args.authority, ROTATION_CTX, tbs);
  let pop: Buffer = Buffer.alloc(0);
  if (args.newKey.kind === Kind.SigPublicKey) {
    if (!args.newSecret || !args.newSecret.publicKey.kid.equals(args.newKey.kid)) throw new UvPqError('KEY', 'new signing key must sign the rotation');
    pop = signInternal(args.newSecret, ROTATION_CTX, tbs);
  }
  return writeHeader(new Writer(), Kind.RotationStatement, args.authority.suite)
    .raw(tbs)
    .bytes(authSig)
    .bytes(pop)
    .done();
}

export function verifyRotation(stmt: Uint8Array, authority: PublicKey, policy: Policy = DEFAULT_POLICY): Rotation {
  const r = new Reader(stmt);
  const h = readHeader(r, Kind.RotationStatement);
  requireSig(policy, h.suite);
  const start = r.offset;
  const oldEnc = r.bytes();
  const newEnc = r.bytes();
  const issuedAtMs = r.u64();
  const oldKeyNotAfterMs = r.u64();
  const reason = r.u8();
  const tbs = Buffer.from(stmt).subarray(start, r.offset);
  const authSig = r.bytes();
  const pop = r.bytes();
  r.end();
  // Validation gaps found by the attack lab (F-07): reason range, time order, and the
  // unsigned header suite must match the authority signature's suite.
  if (!Object.values(RotationReason).includes(reason as 1 | 2 | 3)) throw new UvPqError('DECODE', 'rotation reason');
  if (oldKeyNotAfterMs < issuedAtMs) throw new UvPqError('DECODE', 'oldKeyNotAfterMs before issuedAtMs');
  if (parseSignature(authSig, policy).suite !== h.suite) throw new UvPqError('DECODE', 'header suite does not match authority signature');
  const kindOf = (enc: Buffer) => (enc[5] === Kind.SigPublicKey ? Kind.SigPublicKey : Kind.KemPublicKey);
  const oldKey = decodePublicKey(oldEnc, kindOf(oldEnc), policy);
  const newKey = decodePublicKey(newEnc, kindOf(newEnc), policy);
  if (oldKey.kind !== newKey.kind) throw new UvPqError('DECODE', 'old/new key kind differ');
  if (!verifyInternal(authority, ROTATION_CTX, tbs, authSig, policy)) throw new UvPqError('BAD_SIGNATURE', 'rotation not signed by authority');
  if (newKey.kind === Kind.SigPublicKey && !verifyInternal(newKey, ROTATION_CTX, tbs, pop, policy)) {
    throw new UvPqError('BAD_SIGNATURE', 'missing proof of possession of new key');
  }
  if (newKey.kind !== Kind.SigPublicKey && pop.length !== 0) throw new UvPqError('DECODE', 'unexpected proof');
  return { oldKey, newKey, issuedAtMs, oldKeyNotAfterMs, reason, authorityKid: authority.kid };
}

// ---- keyring ---------------------------------------------------------------

export type KeyState = 'active' | 'decrypt-only' | 'retired';

export interface KeyringEntry {
  key: SecretKey;
  state: KeyState;
}

/**
 * In-memory keyring: exactly one active key per kind; older keys stay
 * decrypt-only until every stored object has been rewrapped, then retired.
 */
export class Keyring {
  private entries: KeyringEntry[] = [];
  add(key: SecretKey, state: KeyState = 'active'): void {
    if (this.entries.some((e) => e.key.publicKey.kid.equals(key.publicKey.kid))) throw new UvPqError('KEY', 'duplicate key');
    if (state === 'active') {
      for (const e of this.entries) if (e.key.kind === key.kind && e.state === 'active') e.state = 'decrypt-only';
    }
    this.entries.push({ key, state });
  }
  active(kind: SecretKey['kind']): SecretKey {
    const e = this.entries.find((x) => x.key.kind === kind && x.state === 'active');
    if (!e) throw new UvPqError('NO_KEY', 'no active key');
    return e.key;
  }
  /** Keys allowed to open existing data (active + decrypt-only). */
  usable(kind: SecretKey['kind']): SecretKey[] {
    return this.entries.filter((x) => x.key.kind === kind && x.state !== 'retired').map((x) => x.key);
  }
  retire(kid: Uint8Array): void {
    const e = this.entries.find((x) => x.key.publicKey.kid.equals(Buffer.from(kid)));
    if (!e) throw new UvPqError('NO_KEY', 'unknown kid');
    if (e.state === 'active') throw new UvPqError('KEY', 'rotate before retiring the active key');
    e.state = 'retired';
  }
  states(): { kid: string; kind: number; suite: number; state: KeyState }[] {
    return this.entries.map((e) => ({ kid: e.key.publicKey.kid.toString('hex'), kind: e.key.kind, suite: e.key.suite, state: e.state }));
  }
}
