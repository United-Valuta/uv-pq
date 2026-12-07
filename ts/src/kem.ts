// Hybrid KEM: X-Wing (draft-connolly-cfrg-xwing-kem-11).
// ML-KEM-768 (FIPS 203) + X25519 (RFC 7748), combiner
//   ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
// UV-PQ does not modify X-Wing; it only wraps its bytes in UV-PQ objects.

import * as nc from 'node:crypto';
import { UvPqError } from './encoding.ts';
import { OID, curvePrivate, exportRawPublic, rawPublic, seedPrivate, sha3_256, shake256, randomBytes, wipe } from './primitives.ts';

export const XWING = {
  secretKeyBytes: 32,
  publicKeyBytes: 1216,
  ciphertextBytes: 1120,
  sharedSecretBytes: 32,
  mlkemPublicKeyBytes: 1184,
  mlkemCiphertextBytes: 1088,
} as const;

const XWING_LABEL = Buffer.from('5c2e2f2f5e5c', 'hex'); // "\./" "/^\"

interface Expanded {
  mlkem: nc.KeyObject;
  x25519: nc.KeyObject;
  pkM: Buffer;
  pkX: Buffer;
}

function expand(sk: Uint8Array): Expanded {
  if (sk.length !== XWING.secretKeyBytes) throw new UvPqError('KEY', 'X-Wing secret key must be 32 bytes');
  const e = shake256(sk, 96);
  try {
    const mlkem = seedPrivate(OID.MLKEM768, e.subarray(0, 64)); // d || z
    const x25519 = curvePrivate(OID.X25519, e.subarray(64, 96));
    return {
      mlkem,
      x25519,
      pkM: exportRawPublic(mlkem, XWING.mlkemPublicKeyBytes),
      pkX: exportRawPublic(x25519, 32),
    };
  } finally {
    wipe(e);
  }
}

export interface KemKeyPair {
  secretKey: Buffer; // 32-byte X-Wing seed
  publicKey: Buffer; // 1216 bytes
}

export function xwingKeyPairDerand(sk: Uint8Array): KemKeyPair {
  const x = expand(sk);
  return { secretKey: Buffer.from(sk), publicKey: Buffer.concat([x.pkM, x.pkX]) };
}

export function xwingGenerate(): KemKeyPair {
  return xwingKeyPairDerand(randomBytes(32));
}

function combine(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Buffer {
  return sha3_256(ssM, ssX, ctX, pkX, XWING_LABEL);
}

/**
 * X25519 with a low-order point yields an all-zero output; refuse it (RFC 7748 §6.1).
 * OpenSSL already fails the derivation in that case; both paths map to UvPqError('KEM')
 * so no backend error escapes.
 */
function x25519(privateKey: nc.KeyObject, peer: Uint8Array): Buffer {
  let ss: Buffer;
  try {
    ss = nc.diffieHellman({ privateKey, publicKey: rawPublic(OID.X25519, peer) });
  } catch {
    throw new UvPqError('KEM', 'X25519 derivation failed (low-order or invalid point)');
  }
  if (ss.every((b) => b === 0)) throw new UvPqError('KEM', 'X25519 low-order point');
  return ss;
}

export function xwingEncapsulate(pk: Uint8Array): { sharedSecret: Buffer; ciphertext: Buffer } {
  if (pk.length !== XWING.publicKeyBytes) throw new UvPqError('KEY', 'X-Wing public key must be 1216 bytes');
  const pkM = pk.subarray(0, XWING.mlkemPublicKeyBytes);
  const pkX = pk.subarray(XWING.mlkemPublicKeyBytes);
  const ek = nc.generateKeyPairSync('x25519');
  const ctX = exportRawPublic(ek.publicKey, 32);
  const ssX = x25519(ek.privateKey, pkX);
  let mlkemPub: nc.KeyObject;
  try {
    mlkemPub = rawPublic(OID.MLKEM768, pkM); // OpenSSL runs the FIPS 203 encapsulation-key check
  } catch {
    throw new UvPqError('KEY', 'invalid ML-KEM-768 public key');
  }
  const { sharedKey: ssM, ciphertext: ctM } = nc.encapsulate(mlkemPub);
  const ss = combine(ssM, ssX, ctX, pkX);
  wipe(ssM, ssX);
  return { sharedSecret: ss, ciphertext: Buffer.concat([ctM, ctX]) };
}

export function xwingDecapsulate(ct: Uint8Array, sk: Uint8Array): Buffer {
  if (ct.length !== XWING.ciphertextBytes) throw new UvPqError('KEM', 'X-Wing ciphertext must be 1120 bytes');
  const x = expand(sk);
  const ctM = ct.subarray(0, XWING.mlkemCiphertextBytes);
  const ctX = ct.subarray(XWING.mlkemCiphertextBytes);
  const ssM = nc.decapsulate(x.mlkem, ctM); // implicit rejection per FIPS 203
  const ssX = x25519(x.x25519, ctX);
  const ss = combine(ssM, ssX, ctX, x.pkX);
  wipe(ssM, ssX);
  return ss;
}
