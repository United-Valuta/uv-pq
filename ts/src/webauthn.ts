// ML-DSA passkeys: COSE_Key encoding (RFC 9964: key type AKP = 7, public key parameter -1; ML-DSA-44/65/87 =
// alg -48/-49/-50) and strict verification of a WebAuthn assertion signed with ML-DSA (FIPS 204, empty context, as
// WebAuthn signs authenticatorData || SHA-256(clientDataJSON)). Experimental: individual draft
// draft-vitap-ml-dsa-webauthn; the FIDO registry has no ML-DSA authentication-algorithm name yet. No own
// cryptography: ML-DSA and SHA-256 come from node:crypto (OpenSSL 3.5); this file only encodes and checks.
import * as nc from 'node:crypto';
import { UvPqError } from './encoding.ts';
import { rawPublic } from './primitives.ts';

export const MLDSA_COSE = {
  'ML-DSA-44': { alg: -48, pub: 1312, oid: '2.16.840.1.101.3.4.3.17' },
  'ML-DSA-65': { alg: -49, pub: 1952, oid: '2.16.840.1.101.3.4.3.18' },
  'ML-DSA-87': { alg: -50, pub: 2592, oid: '2.16.840.1.101.3.4.3.19' },
} as const;
export type MlDsaName = keyof typeof MLDSA_COSE;
const byAlg = new Map<number, MlDsaName>(Object.entries(MLDSA_COSE).map(([n, v]) => [v.alg, n as MlDsaName]));

// ---- minimal deterministic CBOR (RFC 8949 §4.2.1) for the three COSE_Key entries ----
function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
}
const int = (v: number) => (v >= 0 ? head(0, v) : head(1, -1 - v));

/** COSE_Key { 1: 7 (AKP), 3: alg, -1: public key } in deterministic CBOR. */
export function coseKeyMlDsa(name: MlDsaName, pub: Uint8Array): Buffer {
  const p = MLDSA_COSE[name];
  if (pub.length !== p.pub) throw new UvPqError('KEY', `${name} public key must be ${p.pub} bytes`);
  return Buffer.concat([head(5, 3), int(1), int(7), int(3), int(p.alg), int(-1), head(2, pub.length), Buffer.from(pub)]);
}

/** Strict parse: exactly the deterministic encoding coseKeyMlDsa produces; anything else is refused. */
export function parseCoseKeyMlDsa(cose: Uint8Array): { name: MlDsaName; pub: Buffer } {
  const b = Buffer.from(cose);
  let i = 0;
  const arg = (major: number): number => {
    if (i >= b.length || b[i] >> 5 !== major) throw new UvPqError('DECODE', 'COSE_Key: unexpected item');
    const ai = b[i++] & 0x1f;
    if (ai < 24) return ai;
    const len = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : 0;
    if (!len || i + len > b.length) throw new UvPqError('DECODE', 'COSE_Key: unsupported length');
    const v = b.readUIntBE(i, len); i += len;
    if ((len === 1 && v < 24) || (len === 2 && v < 0x100) || (len === 4 && v < 0x10000)) throw new UvPqError('DECODE', 'COSE_Key: non-minimal');
    return v;
  };
  const sint = (): number => (b[i] >> 5 === 1 ? -1 - arg(1) : arg(0));
  if (arg(5) !== 3) throw new UvPqError('DECODE', 'COSE_Key: exactly kty, alg and pub expected');
  if (sint() !== 1 || sint() !== 7) throw new UvPqError('DECODE', 'COSE_Key: kty must be AKP (7)');
  if (sint() !== 3) throw new UvPqError('DECODE', 'COSE_Key: alg expected');
  const name = byAlg.get(sint());
  if (!name) throw new UvPqError('SUITE', 'COSE_Key: not an ML-DSA algorithm');
  if (sint() !== -1) throw new UvPqError('DECODE', 'COSE_Key: public key expected');
  const n = arg(2);
  if (i + n !== b.length) throw new UvPqError('DECODE', 'COSE_Key: length mismatch or trailing bytes');
  const pub = b.subarray(i, i + n);
  if (n !== MLDSA_COSE[name].pub) throw new UvPqError('KEY', `${name} public key must be ${MLDSA_COSE[name].pub} bytes`);
  return { name, pub: Buffer.from(pub) };
}

export interface AssertionExpectation {
  challenge: Uint8Array; // the server's challenge for this ceremony
  origin: string; // exact expected origin
  rpId: string;
  requireUserVerification?: boolean;
  previousSignCount?: number;
}

/** Verify a WebAuthn assertion signed with an ML-DSA credential. Returns the new signature counter.
 *  Checks, in order: clientData type/challenge/origin, rpIdHash, UP (and UV if required), counter, signature. */
export function verifyAssertionMlDsa(coseKey: Uint8Array, authenticatorData: Uint8Array, clientDataJSON: Uint8Array,
  signature: Uint8Array, exp: AssertionExpectation): { signCount: number } {
  const { name, pub } = parseCoseKeyMlDsa(coseKey);
  let cd: { type?: unknown; challenge?: unknown; origin?: unknown };
  try { cd = JSON.parse(Buffer.from(clientDataJSON).toString('utf8')); } catch { throw new UvPqError('DECODE', 'clientDataJSON'); }
  if (cd.type !== 'webauthn.get') throw new UvPqError('POLICY', 'clientData type must be webauthn.get');
  if (cd.challenge !== Buffer.from(exp.challenge).toString('base64url')) throw new UvPqError('POLICY', 'challenge mismatch');
  if (cd.origin !== exp.origin) throw new UvPqError('POLICY', 'origin mismatch');
  const ad = Buffer.from(authenticatorData);
  if (ad.length < 37) throw new UvPqError('DECODE', 'authenticatorData too short');
  if (!nc.timingSafeEqual(ad.subarray(0, 32), nc.createHash('sha256').update(exp.rpId).digest())) throw new UvPqError('POLICY', 'rpIdHash mismatch');
  const flags = ad[32];
  if (!(flags & 0x01)) throw new UvPqError('POLICY', 'user presence flag not set');
  if (exp.requireUserVerification && !(flags & 0x04)) throw new UvPqError('POLICY', 'user verification required');
  const signCount = ad.readUInt32BE(33);
  if (exp.previousSignCount !== undefined && (signCount !== 0 || exp.previousSignCount !== 0) && signCount <= exp.previousSignCount) {
    throw new UvPqError('POLICY', 'signature counter did not increase (possible cloned authenticator)');
  }
  const msg = Buffer.concat([ad, nc.createHash('sha256').update(clientDataJSON).digest()]);
  const key = rawPublic(MLDSA_COSE[name].oid, pub);
  if (!nc.verify(null, msg, key, Buffer.from(signature))) throw new UvPqError('AUTH', `${name} assertion signature invalid`);
  return { signCount };
}
