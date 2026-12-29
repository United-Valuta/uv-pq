// Hybrid signatures: PQ (ML-DSA FIPS 204 or SLH-DSA FIPS 205) AND Ed25519.
// Both components sign the same domain-separated message representative M'
// (same shape as draft-ietf-lamps-pq-composite-sigs, with a UV prefix):
//
//   M' = "UVPQ-v1-SIG\0" || u16 suite || u8 len(ctx) || ctx || SHA-512(M)
//
// The PQ component additionally uses the FIPS 204/205 context string = suite
// name. A signature is valid only if BOTH components verify (AND, no OR).
// Pure PQ suites (ed25519 = false, e.g. 0x0105 ML-DSA-87) have no Ed25519 part: same M', PQ only.

import * as nc from 'node:crypto';
import { UvPqError, Writer, utf8 } from './encoding.ts';
import type { SigParams } from './suites.ts';
import { SIG_PARAMS, edKeyBytes, edSigBytes } from './suites.ts';
import { slhComputeRoot } from './slhroot.ts';
import { OID, curvePrivate, exportRawPublic, exportRawSlhPrivate, rawPrivate, rawPublic, seedPrivate, sha512, randomBytes } from './primitives.ts';

const SIG_PREFIX = Buffer.from('UVPQ-v1-SIG\0', 'ascii');
export const ED25519_SIG_BYTES = 64;

function params(suite: number): SigParams {
  const p = SIG_PARAMS.get(suite);
  if (!p) throw new UvPqError('SUITE', `unknown signature suite 0x${suite.toString(16)}`);
  return p;
}

export interface SigKeyPair {
  suite: number;
  secretKey: Buffer; // pqSecret || ed25519 seed (pure PQ: pqSecret only)
  publicKey: Buffer; // pqPublic || ed25519 public (pure PQ: pqPublic only)
}

function pqPrivate(p: SigParams, sec: Uint8Array): nc.KeyObject {
  return p.pqType.startsWith('slh-dsa') ? rawPrivate(p.pqOid, sec) : seedPrivate(p.pqOid, sec);
}

// SLH-DSA secret = SK.seed || SK.prf || PK.seed || PK.root (n bytes each). OpenSSL imports it
// without recomputing PK.root, so the root is re-derived from the seeds here and a mismatch
// is refused instead of producing signatures that never verify (SPEC §4, attack-lab F-10).
// `checkRoot` is false only for keys sigGenerate() just produced through OpenSSL.
export function sigKeyPairFromSecret(suite: number, secretKey: Uint8Array, checkRoot = true): SigKeyPair {
  const p = params(suite);
  if (secretKey.length !== p.pqSecretBytes + edKeyBytes(p)) throw new UvPqError('KEY', `${p.name} secret key length`);
  if (checkRoot && p.pqType.startsWith('slh-dsa')) {
    const sk = secretKey.subarray(0, p.pqSecretBytes);
    if (!nc.timingSafeEqual(slhComputeRoot(p.pqType, sk), sk.subarray((3 * p.pqSecretBytes) / 4))) {
      throw new UvPqError('KEY', 'SLH-DSA secret key inconsistent (PK.root)');
    }
  }
  const pq = pqPrivate(p, secretKey.subarray(0, p.pqSecretBytes));
  const parts = [exportRawPublic(pq, p.pqPublicKeyBytes)];
  if (p.ed25519) parts.push(exportRawPublic(curvePrivate(OID.Ed25519, secretKey.subarray(p.pqSecretBytes)), 32));
  return { suite, secretKey: Buffer.from(secretKey), publicKey: Buffer.concat(parts) };
}

export function sigGenerate(suite: number): SigKeyPair {
  const p = params(suite);
  let pqSecret: Buffer;
  if (p.pqType.startsWith('slh-dsa')) {
    const k = nc.generateKeyPairSync(p.pqType as 'slh-dsa-sha2-128s');
    pqSecret = exportRawSlhPrivate(k.privateKey, p.pqSecretBytes);
  } else {
    pqSecret = randomBytes(32); // ML-DSA seed xi (FIPS 204 KeyGen_internal input)
  }
  return sigKeyPairFromSecret(suite, p.ed25519 ? Buffer.concat([pqSecret, randomBytes(32)]) : pqSecret, false);
}

export function messageRepresentative(suite: number, context: Uint8Array, message: Uint8Array): Buffer {
  if (context.length > 255) throw new UvPqError('ENCODE', 'context > 255 bytes');
  return new Writer().raw(SIG_PREFIX).u16(suite).short(context).raw(sha512(message)).done();
}

export function sigSign(kp: { suite: number; secretKey: Uint8Array }, context: Uint8Array, message: Uint8Array): Buffer {
  const p = params(kp.suite);
  const mp = messageRepresentative(kp.suite, context, message);
  if (kp.secretKey.length !== p.pqSecretBytes + edKeyBytes(p)) throw new UvPqError('KEY', `${p.name} secret key length`);
  const pq = pqPrivate(p, kp.secretKey.subarray(0, p.pqSecretBytes));
  const pqSig = nc.sign(null, mp, { key: pq, context: utf8(p.name) });
  const edSig = p.ed25519 ? nc.sign(null, mp, curvePrivate(OID.Ed25519, kp.secretKey.subarray(p.pqSecretBytes))) : Buffer.alloc(0);
  if (pqSig.length !== p.pqSignatureBytes || edSig.length !== edSigBytes(p)) {
    throw new UvPqError('BACKEND', 'unexpected signature size');
  }
  return Buffer.concat([pqSig, edSig]);
}

export type PqVerify = (mp: Buffer, key: nc.KeyObject, context: Buffer, sig: Uint8Array) => boolean;
const realPqVerify: PqVerify = (mp, key, context, sig) => nc.verify(null, mp, { key, context }, sig);
/**
 * Fault countermeasure (ePrint 2025/2029: one fault in ML-DSA verify can let a forgery pass): run the PQ check twice,
 * independently; both runs must return exactly `true`. Does not cover a fault that hits both runs alike.
 * A pure function of its arguments (round 25, C-c): there is NO global switch that could replace the verifier.
 */
export function pqVerifyTwice(verify: PqVerify, mp: Buffer, key: nc.KeyObject, context: Buffer, sig: Uint8Array): boolean {
  // Both runs ALWAYS happen (no `&&` short-circuit), as in Rust `pq_verify_twice`: otherwise a broken PQ half costs
  // one run and a broken Ed25519 half two, which the J3 timing run (2026-12-24, n = 2,000,000) showed as |t| ~ 20000.
  const first = verify(mp, key, context, sig) === true;
  const second = verify(mp, key, context, sig) === true;
  return first && second;
}

export function sigVerify(suite: number, publicKey: Uint8Array, context: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  const p = params(suite);
  if (publicKey.length !== p.pqPublicKeyBytes + edKeyBytes(p)) return false;
  if (signature.length !== p.pqSignatureBytes + edSigBytes(p)) return false;
  const mp = messageRepresentative(suite, context, message);
  let pqOk = false;
  let edOk = !p.ed25519; // pure PQ: no classical component to check
  try {
    const pq = rawPublic(p.pqOid, publicKey.subarray(0, p.pqPublicKeyBytes));
    pqOk = pqVerifyTwice(realPqVerify, mp, pq, utf8(p.name), signature.subarray(0, p.pqSignatureBytes));
  } catch {
    pqOk = false;
  }
  if (p.ed25519) {
    try {
      const ed = rawPublic(OID.Ed25519, publicKey.subarray(p.pqPublicKeyBytes));
      edOk = nc.verify(null, mp, ed, signature.subarray(p.pqSignatureBytes));
    } catch {
      edOk = false;
    }
  }
  return pqOk && edOk;
}
