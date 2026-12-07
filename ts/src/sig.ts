// Hybrid signatures: PQ (ML-DSA FIPS 204 or SLH-DSA FIPS 205) AND Ed25519.
// Both components sign the same domain-separated message representative M'
// (same shape as draft-ietf-lamps-pq-composite-sigs, with a UV prefix):
//
//   M' = "UVPQ-v1-SIG\0" || u16 suite || u8 len(ctx) || ctx || SHA-512(M)
//
// The PQ component additionally uses the FIPS 204/205 context string = suite
// name. A signature is valid only if BOTH components verify (AND, no OR).

import * as nc from 'node:crypto';
import { UvPqError, Writer, utf8 } from './encoding.ts';
import type { SigParams } from './suites.ts';
import { SIG_PARAMS } from './suites.ts';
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
  secretKey: Buffer; // pqSecret || ed25519 seed
  publicKey: Buffer; // pqPublic || ed25519 public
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
  if (secretKey.length !== p.pqSecretBytes + 32) throw new UvPqError('KEY', `${p.name} secret key length`);
  if (checkRoot && p.pqType.startsWith('slh-dsa')) {
    const sk = secretKey.subarray(0, p.pqSecretBytes);
    if (!nc.timingSafeEqual(slhComputeRoot(p.pqType, sk), sk.subarray((3 * p.pqSecretBytes) / 4))) {
      throw new UvPqError('KEY', 'SLH-DSA secret key inconsistent (PK.root)');
    }
  }
  const pq = pqPrivate(p, secretKey.subarray(0, p.pqSecretBytes));
  const ed = curvePrivate(OID.Ed25519, secretKey.subarray(p.pqSecretBytes));
  return {
    suite,
    secretKey: Buffer.from(secretKey),
    publicKey: Buffer.concat([exportRawPublic(pq, p.pqPublicKeyBytes), exportRawPublic(ed, 32)]),
  };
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
  return sigKeyPairFromSecret(suite, Buffer.concat([pqSecret, randomBytes(32)]), false);
}

export function messageRepresentative(suite: number, context: Uint8Array, message: Uint8Array): Buffer {
  if (context.length > 255) throw new UvPqError('ENCODE', 'context > 255 bytes');
  return new Writer().raw(SIG_PREFIX).u16(suite).short(context).raw(sha512(message)).done();
}

export function sigSign(kp: { suite: number; secretKey: Uint8Array }, context: Uint8Array, message: Uint8Array): Buffer {
  const p = params(kp.suite);
  const mp = messageRepresentative(kp.suite, context, message);
  const pq = pqPrivate(p, kp.secretKey.subarray(0, p.pqSecretBytes));
  const ed = curvePrivate(OID.Ed25519, kp.secretKey.subarray(p.pqSecretBytes));
  const pqSig = nc.sign(null, mp, { key: pq, context: utf8(p.name) });
  const edSig = nc.sign(null, mp, ed);
  if (pqSig.length !== p.pqSignatureBytes || edSig.length !== ED25519_SIG_BYTES) {
    throw new UvPqError('BACKEND', 'unexpected signature size');
  }
  return Buffer.concat([pqSig, edSig]);
}

export function sigVerify(suite: number, publicKey: Uint8Array, context: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  const p = params(suite);
  if (publicKey.length !== p.pqPublicKeyBytes + 32) return false;
  if (signature.length !== p.pqSignatureBytes + ED25519_SIG_BYTES) return false;
  const mp = messageRepresentative(suite, context, message);
  let pqOk = false;
  let edOk = false;
  try {
    const pq = rawPublic(p.pqOid, publicKey.subarray(0, p.pqPublicKeyBytes));
    pqOk = nc.verify(null, mp, { key: pq, context: utf8(p.name) }, signature.subarray(0, p.pqSignatureBytes));
  } catch {
    pqOk = false;
  }
  try {
    const ed = rawPublic(OID.Ed25519, publicKey.subarray(p.pqPublicKeyBytes));
    edOk = nc.verify(null, mp, ed, signature.subarray(p.pqSignatureBytes));
  } catch {
    edOk = false;
  }
  return pqOk && edOk;
}
