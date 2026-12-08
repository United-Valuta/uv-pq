// RFC 10073 (Composite ML-DSA) interop export — research round 2026-12-08, R-06.
//
// UV-PQ objects keep their own wire format (SPEC §5.2). This module produces and checks
// signatures that are byte-compatible with RFC 10073 for parties that speak the IETF
// composite format (X.509 / CMS / PKI). No new primitive: pure ML-DSA (FIPS 204, hedged, via
// OpenSSL) and Ed25519 (RFC 8032), combined exactly as RFC 10073 §2.2 / §3.2 / §3.3:
//
//   M'       = Prefix || Label || u8 len(ctx) || ctx || PH(M)
//   mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx = Label)
//   tradSig  = Ed25519.Sign(tradSK, M')
//   sig      = mldsaSig || tradSig           valid iff BOTH verify
//
// Key layouts (RFC 10073 §4): public = mldsaPK || tradPK, private = mldsaSeed(32) || tradSK.
// These are the same bytes as a UV-PQ 0x0101 key, but a key SHOULD serve one format only:
// generate a separate key for RFC 10073 use (SPEC §5.3).
//
// Only id-MLDSA65-Ed25519-SHA512 is offered: it is the pairing UV-PQ already uses and the
// one OpenPGP (RFC 9980) makes mandatory. Not yet checked against the RFC's published test
// vectors (needs the vector file; see research/PQ_FRONTRUNNER_2026-12.md, R-06).

import * as nc from 'node:crypto';
import { UvPqError } from './encoding.ts';
import { OID, curvePrivate, exportRawPublic, randomBytes, rawPublic, seedPrivate, sha512 } from './primitives.ts';

/** ASCII "CompositeAlgorithmSignatures2025" (RFC 10073 §2.2). */
export const COMPOSITE_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');

export interface CompositeAlgorithm {
  readonly name: string;
  /** dotted OID */
  readonly oid: string;
  readonly label: Buffer;
  readonly mldsaOid: string;
  readonly mldsaPublicKeyBytes: number;
  readonly mldsaSignatureBytes: number;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;
}

export const MLDSA65_ED25519_SHA512: CompositeAlgorithm = Object.freeze({
  name: 'id-MLDSA65-Ed25519-SHA512',
  oid: '1.3.6.1.5.5.7.6.48',
  label: Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512', 'ascii'),
  mldsaOid: '2.16.840.1.101.3.4.3.18',
  mldsaPublicKeyBytes: 1952,
  mldsaSignatureBytes: 3309,
  publicKeyBytes: 1952 + 32,
  secretKeyBytes: 32 + 32,
  signatureBytes: 3309 + 64,
});

export interface CompositeKeyPair {
  algorithm: CompositeAlgorithm;
  publicKey: Buffer;
  secretKey: Buffer;
}

/** RFC 10073 §2.2 message representative. `ctx` defaults to the empty string. */
export function compositeMessageRepresentative(alg: CompositeAlgorithm, message: Uint8Array, ctx: Uint8Array = Buffer.alloc(0)): Buffer {
  if (ctx.length > 255) throw new UvPqError('ENCODE', 'composite context > 255 bytes');
  return Buffer.concat([COMPOSITE_PREFIX, alg.label, Buffer.from([ctx.length]), ctx, sha512(message)]);
}

function keyObjects(alg: CompositeAlgorithm, secretKey: Uint8Array) {
  if (secretKey.length !== alg.secretKeyBytes) throw new UvPqError('KEY', `${alg.name} private key length`);
  return { mldsa: seedPrivate(alg.mldsaOid, secretKey.subarray(0, 32)), ed: curvePrivate(OID.Ed25519, secretKey.subarray(32)) };
}

export function compositeKeyPairFromSecret(alg: CompositeAlgorithm, secretKey: Uint8Array): CompositeKeyPair {
  const k = keyObjects(alg, secretKey);
  return {
    algorithm: alg,
    secretKey: Buffer.from(secretKey),
    publicKey: Buffer.concat([exportRawPublic(k.mldsa, alg.mldsaPublicKeyBytes), exportRawPublic(k.ed, 32)]),
  };
}

export function compositeGenerate(alg: CompositeAlgorithm = MLDSA65_ED25519_SHA512): CompositeKeyPair {
  return compositeKeyPairFromSecret(alg, randomBytes(alg.secretKeyBytes));
}

/** RFC 10073 §3.3. Returns false for every invalid input (wrong lengths, bad keys, bad signatures). */
export function compositeVerify(alg: CompositeAlgorithm, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array, ctx: Uint8Array = Buffer.alloc(0)): boolean {
  if (ctx.length > 255) return false;
  if (publicKey.length !== alg.publicKeyBytes || signature.length !== alg.signatureBytes) return false;
  const mp = compositeMessageRepresentative(alg, message, ctx);
  try {
    const pq = rawPublic(alg.mldsaOid, publicKey.subarray(0, alg.mldsaPublicKeyBytes));
    if (!nc.verify(null, mp, { key: pq, context: alg.label }, signature.subarray(0, alg.mldsaSignatureBytes))) return false;
    const ed = rawPublic(OID.Ed25519, publicKey.subarray(alg.mldsaPublicKeyBytes));
    return nc.verify(null, mp, ed, signature.subarray(alg.mldsaSignatureBytes));
  } catch {
    return false;
  }
}

/** RFC 10073 §3.2, hedged ML-DSA, with the UV-PQ verify-after-sign check (SPEC §5.2.1). */
export function compositeSign(kp: CompositeKeyPair, message: Uint8Array, ctx: Uint8Array = Buffer.alloc(0)): Buffer {
  const alg = kp.algorithm;
  const k = keyObjects(alg, kp.secretKey);
  const mp = compositeMessageRepresentative(alg, message, ctx);
  const sig = Buffer.concat([nc.sign(null, mp, { key: k.mldsa, context: alg.label }), nc.sign(null, mp, k.ed)]);
  if (sig.length !== alg.signatureBytes || !compositeVerify(alg, kp.publicKey, message, sig, ctx)) {
    throw new UvPqError('BACKEND', 'composite signature failed its verify-after-sign self-check; not released');
  }
  return sig;
}
