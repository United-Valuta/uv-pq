// UV-PQ v1 objects: common header, key objects, key ids, detached signatures.
//
// Header (8 bytes): "UVPQ" | u8 version=1 | u8 kind | u16 suite
// Everything after the header is the kind-specific body (see SPEC.md §4).

import { Reader, UvPqError, Writer, contextBytes, decodeUtf8Strict, utf8 } from './encoding.ts';
import type { Policy } from './suites.ts';
import type { ProfileId } from './suites.ts';
import { ALL_SUITES, DEFAULT_POLICY, Kind, KemSuite, MAGIC, SIG_PARAMS, VERSION, edKeyBytes, edSigBytes, profileSuites, requireKem, requireSig } from './suites.ts';
import { sha3_256 } from './primitives.ts';
import { kemImpl } from './kem.ts';
import { sigGenerate, sigKeyPairFromSecret, sigSign, sigVerify } from './sig.ts';

export interface Header {
  kind: number;
  suite: number;
}

export function writeHeader(w: Writer, kind: number, suite: number): Writer {
  return w.raw(MAGIC).u8(VERSION).u8(kind).u16(suite);
}

export function readHeader(r: Reader, expectKind: number): Header {
  const magic = r.raw(4);
  if (!magic.equals(MAGIC)) throw new UvPqError('DECODE', 'not a UV-PQ object');
  const version = r.u8();
  if (version !== VERSION) throw new UvPqError('VERSION', `unsupported UV-PQ version ${version}`);
  const kind = r.u8();
  if (kind !== expectKind) throw new UvPqError('DECODE', `expected kind 0x${expectKind.toString(16)}, got 0x${kind.toString(16)}`);
  return { kind, suite: r.u16() };
}

/** Key id: first 16 bytes of SHA3-256("UVPQ-v1-KID\0" || kind || suite || publicKey). */
export function keyId(kind: number, suite: number, publicKey: Uint8Array): Buffer {
  const pre = new Writer().raw(utf8('UVPQ-v1-KID\0')).u8(kind).u16(suite).done();
  return sha3_256(pre, publicKey).subarray(0, 16);
}

// ---- key objects ----------------------------------------------------------

export interface PublicKey {
  kind: typeof Kind.KemPublicKey | typeof Kind.SigPublicKey;
  suite: number;
  key: Buffer;
  kid: Buffer;
}
export interface SecretKey {
  kind: typeof Kind.KemSecretKey | typeof Kind.SigSecretKey;
  suite: number;
  key: Buffer;
  publicKey: PublicKey;
}

function pubSize(kind: number, suite: number): number {
  if (kind === Kind.KemPublicKey) {
    return kemImpl(suite).publicKeyBytes;
  } else {
    const p = SIG_PARAMS.get(suite);
    if (p) return p.pqPublicKeyBytes + edKeyBytes(p);
  }
  throw new UvPqError('SUITE', `unknown suite 0x${suite.toString(16)}`);
}

function mkPublic(kind: PublicKey['kind'], suite: number, key: Buffer): PublicKey {
  return { kind, suite, key, kid: keyId(kind, suite, key) };
}

/**
 * Generate a KEM key. The default stays X-Wing (0x0001) so existing callers do not change
 * suite silently; pass KemSuite.MLKEM1024_P384, or use generateKemKeyForProfile(), for long-lived data.
 */
export function generateKemKey(suite: number = KemSuite.XWING): SecretKey {
  requireKem(ALL_SUITES, suite);
  const kp = kemImpl(suite).generate();
  return { kind: Kind.KemSecretKey, suite, key: kp.secretKey, publicKey: mkPublic(Kind.KemPublicKey, suite, kp.publicKey) };
}

/** KEM key for a profile: LONG_LIVED -> 0x0002 MLKEM1024-P384, INTERACTIVE -> 0x0001 X-Wing. */
export function generateKemKeyForProfile(profile: ProfileId): SecretKey {
  return generateKemKey(profileSuites(profile).kem);
}

/**
 * Signature key for a profile: LONG_LIVED -> 0x0102 ML-DSA-87 + Ed25519 (with `root: true`:
 * 0x0104 SLH-DSA-SHA2-256s + Ed25519), INTERACTIVE -> 0x0101 ML-DSA-65 + Ed25519.
 */
export function generateSigKeyForProfile(profile: ProfileId, opts: { root?: boolean } = {}): SecretKey {
  const p = profileSuites(profile);
  return generateSigKey(opts.root ? p.rootSig : p.sig);
}

export function generateSigKey(suite: number): SecretKey {
  requireSig(ALL_SUITES, suite);
  const kp = sigGenerate(suite);
  return { kind: Kind.SigSecretKey, suite, key: kp.secretKey, publicKey: mkPublic(Kind.SigPublicKey, suite, kp.publicKey) };
}

export function encodePublicKey(pk: PublicKey): Buffer {
  return writeHeader(new Writer(), pk.kind, pk.suite).bytes(pk.key).done();
}

export function decodePublicKey(buf: Uint8Array, kind: PublicKey['kind'], policy: Policy = DEFAULT_POLICY): PublicKey {
  const r = new Reader(buf);
  const h = readHeader(r, kind);
  if (kind === Kind.KemPublicKey) requireKem(policy, h.suite);
  else requireSig(policy, h.suite);
  const key = r.bytes();
  r.end();
  if (key.length !== pubSize(kind, h.suite)) throw new UvPqError('KEY', 'public key length');
  return mkPublic(kind, h.suite, key);
}

/** Plain secret key encoding. Store it only inside protectSecretKey() / a KMS. */
export function encodeSecretKey(sk: SecretKey): Buffer {
  return writeHeader(new Writer(), sk.kind, sk.suite).bytes(sk.key).done();
}

export function decodeSecretKey(buf: Uint8Array, kind: SecretKey['kind'], policy: Policy = DEFAULT_POLICY): SecretKey {
  const r = new Reader(buf);
  const h = readHeader(r, kind);
  const key = r.bytes();
  r.end();
  if (kind === Kind.KemSecretKey) {
    requireKem(policy, h.suite);
    const kp = kemImpl(h.suite).keyPairDerand(key);
    return { kind, suite: h.suite, key, publicKey: mkPublic(Kind.KemPublicKey, h.suite, kp.publicKey) };
  }
  requireSig(policy, h.suite);
  const kp = sigKeyPairFromSecret(h.suite, key);
  return { kind, suite: h.suite, key, publicKey: mkPublic(Kind.SigPublicKey, h.suite, kp.publicKey) };
}

// ---- detached signatures --------------------------------------------------
// Body: kid(16) | short context | bytes signature
// The context (e.g. "uv-auth/access-token", "uv-release/windows") is part of
// what is signed, so a signature made for one purpose never verifies for another.

// Contexts the library itself signs under. Public sign()/verify() refuse them, so an
// application that signs caller-chosen (context, message) pairs cannot be turned into an
// oracle for rotation statements or envelope signatures (SPEC §5.2, attack-lab F-08).
// 'uv-wallet/intent' (A-F2): wallet intents are signed by signWalletIntent only, so a public sign() can never
// produce a signature that verifyWalletIntent would accept for a caller-chosen payload.
const RESERVED_EXACT = new Set(['uvpq-rotation', 'uvpq-rotation/seq', 'uv-wallet/intent']);
const RESERVED_PREFIX = ['uvpq-seal/', 'uvpq-provenance/'];
const isReserved = (c: string) => RESERVED_EXACT.has(c) || RESERVED_PREFIX.some((p) => c.startsWith(p));

export function sign(signer: SecretKey, context: string, message: Uint8Array): Buffer {
  if (isReserved(context)) throw new UvPqError('CONTEXT', 'context is reserved for the library');
  return signInternal(signer, context, message);
}

/** @internal library-reserved contexts (rotation, seal). */
export function signInternal(signer: SecretKey, context: string, message: Uint8Array): Buffer {
  if (signer.kind !== Kind.SigSecretKey) throw new UvPqError('KEY', 'not a signature key');
  const ctx = contextBytes(context);
  const sig = sigSign({ suite: signer.suite, secretKey: signer.key }, ctx, message);
  // Fault countermeasure (SPEC §5.2.1): a signature is released only after it verifies
  // against the key's stored public key. A glitched ML-DSA/SLH-DSA/Ed25519 computation or a
  // corrupted secret key then yields an error instead of a faulty signature that could leak
  // key material (differential fault attacks on deterministic Ed25519, ML-DSA loop-abort).
  if (!sigVerify(signer.suite, signer.publicKey.key, ctx, message, sig)) {
    throw new UvPqError('BACKEND', 'signature failed its verify-after-sign self-check; not released');
  }
  return writeHeader(new Writer(), Kind.Signature, signer.suite)
    .raw(signer.publicKey.kid)
    .short(ctx)
    .bytes(sig)
    .done();
}

export interface ParsedSignature {
  suite: number;
  kid: Buffer;
  context: string;
  contextBytes: Buffer;
  signature: Buffer;
}

export function parseSignature(buf: Uint8Array, policy: Policy = DEFAULT_POLICY): ParsedSignature {
  const r = new Reader(buf);
  const h = readHeader(r, Kind.Signature);
  const p = requireSig(policy, h.suite);
  const kid = r.raw(16);
  const ctxRaw = r.short();
  const context = decodeUtf8Strict(ctxRaw);
  const signature = r.bytes();
  r.end();
  if (signature.length !== p.pqSignatureBytes + edSigBytes(p)) throw new UvPqError('DECODE', 'signature length');
  return { suite: h.suite, kid, context, contextBytes: Buffer.from(ctxRaw), signature };
}

/**
 * Verify a detached signature. The caller states the context it expects;
 * a signature made under any other context is rejected. Returns false for
 * any invalid signature; throws only for malformed/disallowed objects.
 */
export function verify(signer: PublicKey, expectedContext: string, message: Uint8Array, sigObject: Uint8Array, policy: Policy = DEFAULT_POLICY): boolean {
  if (isReserved(expectedContext)) throw new UvPqError('CONTEXT', 'context is reserved for the library');
  return verifyInternal(signer, expectedContext, message, sigObject, policy);
}

/** At most this many signatures are looked at in one quorum check (same bound as release bundles). */
export const MAX_QUORUM_SIGNATURES = 64;

/**
 * k-of-n quorum over one (context, message) (Lab R1-2/R2-2, the same rule as the release root quorum): counts the
 * DISTINCT signers of `signers` (by kid and suite) with a valid signature. A signature that does not parse, names a
 * key outside `signers`, repeats an already counted signer, or was made under another context does not count.
 * Returns the kids that counted when there are at least k, else throws AUTH. k must be 1..signers.length (POLICY),
 * signers must not list one key twice, and more than MAX_QUORUM_SIGNATURES signatures are refused (DECODE). Same
 * contract as Rust uvpq::objects::verify_quorum.
 */
export function verifyQuorum(signers: PublicKey[], k: number, context: string, message: Uint8Array, signatures: Uint8Array[], policy: Policy = DEFAULT_POLICY): Buffer[] {
  if (isReserved(context)) throw new UvPqError('CONTEXT', 'context is reserved for the library');
  if (!Number.isInteger(k) || k < 1 || k > signers.length) throw new UvPqError('POLICY', 'quorum k out of range');
  if (signers.some((a, i) => signers.slice(0, i).some((b) => b.kid.equals(a.kid)))) throw new UvPqError('POLICY', 'signer listed twice');
  if (signatures.length > MAX_QUORUM_SIGNATURES) throw new UvPqError('DECODE', 'too many signatures for a quorum check');
  const counted: Buffer[] = [];
  for (const s of signatures) {
    let p;
    try { p = parseSignature(s, policy); } catch { continue; }
    if (counted.some((c) => c.equals(p.kid))) continue;
    const pk = signers.find((x) => x.kid.equals(p.kid) && x.suite === p.suite);
    if (!pk) continue;
    let ok = false;
    try { ok = verifyInternal(pk, context, message, s, policy); } catch { ok = false; }
    if (ok) counted.push(Buffer.from(p.kid));
  }
  if (counted.length < k) throw new UvPqError('AUTH', `quorum not reached: ${counted.length} of ${k}`);
  return counted;
}

/**
 * Verify many signatures over the SAME (context, message) by different signers, e.g. the votes of a consensus
 * round. One boolean per item, in order; a malformed signature object or a wrong signer is `false`, never an
 * exception. Throws only for a reserved context. Same contract as Rust `uvpq::objects::verify_many`
 * (sequential here). For a k-of-n decision use verifyQuorum, which counts distinct signers.
 */
export function verifyMany(context: string, message: Uint8Array, items: ReadonlyArray<readonly [PublicKey, Uint8Array]>, policy: Policy = DEFAULT_POLICY): boolean[] {
  if (isReserved(context)) throw new UvPqError('CONTEXT', 'context is reserved for the library');
  return items.map(([pk, sig]) => {
    try {
      return verifyInternal(pk, context, message, sig, policy);
    } catch {
      return false;
    }
  });
}

/** @internal */
export function verifyInternal(signer: PublicKey, expectedContext: string, message: Uint8Array, sigObject: Uint8Array, policy: Policy = DEFAULT_POLICY): boolean {
  const expected = contextBytes(expectedContext);
  const s = parseSignature(sigObject, policy);
  if (signer.kind !== Kind.SigPublicKey) throw new UvPqError('KEY', 'not a signature public key');
  if (s.suite !== signer.suite || !s.kid.equals(signer.kid)) return false;
  if (!s.contextBytes.equals(expected)) return false;
  return sigVerify(s.suite, signer.key, s.contextBytes, message, s.signature);
}
