// Hybrid KEMs. UV-PQ does not modify either construction; it only wraps their bytes in UV-PQ objects.
//
// 0x0001 X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 (FIPS 203) + X25519 (RFC 7748),
//   ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
// 0x0002 MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3, CG framework of
//   draft-irtf-cfrg-hybrid-kems-12): ML-KEM-1024 (FIPS 203) + the P-384 nominal group (SP 800-186),
//   PRG SHAKE256, C2PRI combiner ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384").
//   The draft can still change before it becomes an RFC; the revision is pinned in SPEC.md.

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
  // OR over every byte, no early exit (assurance TS-1, 2026-12-29); OpenSSL already refuses low-order points above.
  if (ss.reduce((acc, b) => acc | b, 0) === 0) throw new UvPqError('KEM', 'X25519 low-order point');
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

// ---- 0x0002 MLKEM1024-P384 ---------------------------------------------------

export const MLKEM1024_P384 = {
  secretKeyBytes: 32,
  publicKeyBytes: 1665,
  ciphertextBytes: 1665,
  sharedSecretBytes: 32,
  mlkemPublicKeyBytes: 1568,
  mlkemCiphertextBytes: 1568,
  /** SEC1 uncompressed point (0x04 || X || Y) */
  p384ElementBytes: 97,
  p384ScalarBytes: 48,
} as const;

const MLKEM1024_P384_LABEL = Buffer.from('MLKEM1024-P384', 'ascii'); // 4d4c4b454d313032342d50333834
// P-384 group order n (SP 800-186 §3.2.1.4), big-endian.
const P384_ORDER = Buffer.from(
  'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973', 'hex');

/**
 * RandomScalar for the P-384 nominal group (concrete-hybrid-kems §3.1.1): OS2IP of the
 * 48-byte seed, rejected if 0 or >= n. With Nseed = Nscalar = 48 there is no second
 * candidate, so a rejection (probability < 2^-192) is an error. Branch-free comparison.
 */
function p384Scalar(seed: Uint8Array): Buffer {
  if (seed.length !== MLKEM1024_P384.p384ScalarBytes) throw new UvPqError('KEY', 'P-384 seed must be 48 bytes');
  let lt = 0; // becomes 1 at the first byte where seed < order, if no earlier byte had seed > order
  let gt = 0;
  let nonzero = 0;
  for (let i = 0; i < 48; i++) {
    const a = seed[i];
    const b = P384_ORDER[i];
    const undecided = 1 ^ (lt | gt);
    lt |= undecided & (((a - b) >>> 31) & 1);
    gt |= undecided & (((b - a) >>> 31) & 1);
    nonzero |= a;
  }
  if ((lt & (nonzero !== 0 ? 1 : 0)) !== 1) throw new UvPqError('KEY', 'P-384 RandomScalar rejection');
  return Buffer.from(seed);
}

function p384Private(scalar: Uint8Array): nc.ECDH {
  const e = nc.createECDH('secp384r1');
  e.setPrivateKey(Buffer.from(scalar));
  return e;
}

/** Exp(g, RandomScalar(seed)) as a SEC1 uncompressed point. @internal (test vectors) */
export function p384PublicFromSeed(seed: Uint8Array): Buffer {
  const k = p384Scalar(seed);
  try {
    return p384Private(k).getPublicKey(null, 'uncompressed');
  } finally {
    wipe(k);
  }
}

/** ElementToSharedSecret(Exp(peer, k)): 48-byte X coordinate. Peer must be a valid uncompressed point. */
function p384Dh(own: nc.ECDH, peer: Uint8Array): Buffer {
  if (peer.length !== MLKEM1024_P384.p384ElementBytes || peer[0] !== 0x04) {
    throw new UvPqError('KEM', 'P-384 element must be an uncompressed SEC1 point');
  }
  try {
    return own.computeSecret(Buffer.from(peer)); // OpenSSL checks the point is on the curve
  } catch {
    throw new UvPqError('KEM', 'P-384 derivation failed (invalid point)');
  }
}

interface ExpandedP384 {
  mlkem: nc.KeyObject;
  p384: nc.ECDH;
  pkM: Buffer;
  pkT: Buffer;
}

function expandP384(sk: Uint8Array): ExpandedP384 {
  if (sk.length !== MLKEM1024_P384.secretKeyBytes) throw new UvPqError('KEY', 'MLKEM1024-P384 secret key must be 32 bytes');
  const e = shake256(sk, 64 + 48); // seed_PQ (d || z) || seed_T
  try {
    const mlkem = seedPrivate(OID.MLKEM1024, e.subarray(0, 64));
    const k = p384Scalar(e.subarray(64));
    const p384 = p384Private(k);
    wipe(k);
    return { mlkem, p384, pkM: exportRawPublic(mlkem, MLKEM1024_P384.mlkemPublicKeyBytes), pkT: p384.getPublicKey(null, 'uncompressed') };
  } finally {
    wipe(e);
  }
}

function combineP384(ssPq: Uint8Array, ssT: Uint8Array, ctT: Uint8Array, ekT: Uint8Array): Buffer {
  return sha3_256(ssPq, ssT, ctT, ekT, MLKEM1024_P384_LABEL);
}

export function mlkem1024p384KeyPairDerand(sk: Uint8Array): KemKeyPair {
  const x = expandP384(sk);
  return { secretKey: Buffer.from(sk), publicKey: Buffer.concat([x.pkM, x.pkT]) };
}

export function mlkem1024p384Generate(): KemKeyPair {
  for (;;) {
    const seed = randomBytes(32);
    try {
      return mlkem1024p384KeyPairDerand(seed);
    } catch (e) {
      // DeriveKeyPair fails only on a P-384 scalar rejection (< 2^-192); draw a new seed.
      if (!(e instanceof UvPqError) || e.code !== 'KEY') throw e;
    } finally {
      wipe(seed);
    }
  }
}

export function mlkem1024p384Encapsulate(pk: Uint8Array): { sharedSecret: Buffer; ciphertext: Buffer } {
  if (pk.length !== MLKEM1024_P384.publicKeyBytes) throw new UvPqError('KEY', 'MLKEM1024-P384 public key must be 1665 bytes');
  const pkM = pk.subarray(0, MLKEM1024_P384.mlkemPublicKeyBytes);
  const pkT = pk.subarray(MLKEM1024_P384.mlkemPublicKeyBytes);
  let mlkemPub: nc.KeyObject;
  try {
    mlkemPub = rawPublic(OID.MLKEM1024, pkM); // OpenSSL runs the FIPS 203 encapsulation-key check
  } catch {
    throw new UvPqError('KEY', 'invalid ML-KEM-1024 public key');
  }
  if (pkT.length !== MLKEM1024_P384.p384ElementBytes || pkT[0] !== 0x04) throw new UvPqError('KEY', 'invalid P-384 public key');
  const seedE = randomBytes(48);
  const kE = p384Scalar(seedE);
  wipe(seedE);
  const eph = p384Private(kE);
  wipe(kE);
  const ctT = eph.getPublicKey(null, 'uncompressed');
  let ssT: Buffer;
  try {
    ssT = p384Dh(eph, pkT);
  } catch {
    throw new UvPqError('KEY', 'invalid P-384 public key');
  }
  const { sharedKey: ssM, ciphertext: ctM } = nc.encapsulate(mlkemPub);
  const ss = combineP384(ssM, ssT, ctT, pkT);
  wipe(ssM, ssT);
  return { sharedSecret: ss, ciphertext: Buffer.concat([ctM, ctT]) };
}

export function mlkem1024p384Decapsulate(ct: Uint8Array, sk: Uint8Array): Buffer {
  if (ct.length !== MLKEM1024_P384.ciphertextBytes) throw new UvPqError('KEM', 'MLKEM1024-P384 ciphertext must be 1665 bytes');
  const x = expandP384(sk);
  const ctM = ct.subarray(0, MLKEM1024_P384.mlkemCiphertextBytes);
  const ctT = ct.subarray(MLKEM1024_P384.mlkemCiphertextBytes);
  const ssT = p384Dh(x.p384, ctT); // explicit rejection on an invalid point (public data only)
  const ssM = nc.decapsulate(x.mlkem, ctM); // implicit rejection per FIPS 203
  const ss = combineP384(ssM, ssT, ctT, x.pkT);
  wipe(ssM, ssT);
  return ss;
}

// ---- 0x0003 pure ML-KEM-1024 (CNSA 2.0 end state) ----------------------------
// Secret = 32-byte seed; (d || z) = SHAKE256(seed, 64) as in the hybrid suites; shared secret = the FIPS 203
// shared secret unchanged (the envelope KDF binds suite id and context). No classical component.

export const MLKEM1024 = {
  id: 0x0003,
  secretKeyBytes: 32,
  publicKeyBytes: 1568,
  ciphertextBytes: 1568,
} as const;

function expandMlkem1024(sk: Uint8Array): { mlkem: nc.KeyObject; pk: Buffer } {
  if (sk.length !== MLKEM1024.secretKeyBytes) throw new UvPqError('KEY', 'ML-KEM-1024 secret key must be 32 bytes');
  const e = shake256(sk, 64);
  try {
    const mlkem = seedPrivate(OID.MLKEM1024, e);
    return { mlkem, pk: exportRawPublic(mlkem, MLKEM1024.publicKeyBytes) };
  } finally {
    wipe(e);
  }
}

export function mlkem1024KeyPairDerand(sk: Uint8Array): KemKeyPair {
  return { secretKey: Buffer.from(sk), publicKey: expandMlkem1024(sk).pk };
}

export function mlkem1024Generate(): KemKeyPair {
  const seed = randomBytes(32);
  try {
    return mlkem1024KeyPairDerand(seed);
  } finally {
    wipe(seed);
  }
}

export function mlkem1024Encapsulate(pk: Uint8Array): { sharedSecret: Buffer; ciphertext: Buffer } {
  if (pk.length !== MLKEM1024.publicKeyBytes) throw new UvPqError('KEY', 'ML-KEM-1024 public key must be 1568 bytes');
  let pub: nc.KeyObject;
  try {
    pub = rawPublic(OID.MLKEM1024, pk); // OpenSSL runs the FIPS 203 encapsulation-key check
  } catch {
    throw new UvPqError('KEY', 'invalid ML-KEM-1024 public key');
  }
  const { sharedKey, ciphertext } = nc.encapsulate(pub);
  return { sharedSecret: Buffer.from(sharedKey), ciphertext: Buffer.from(ciphertext) };
}

export function mlkem1024Decapsulate(ct: Uint8Array, sk: Uint8Array): Buffer {
  if (ct.length !== MLKEM1024.ciphertextBytes) throw new UvPqError('KEM', 'ML-KEM-1024 ciphertext must be 1568 bytes');
  return Buffer.from(nc.decapsulate(expandMlkem1024(sk).mlkem, ct)); // implicit rejection per FIPS 203
}

// ---- suite dispatch ----------------------------------------------------------

export interface KemImpl {
  readonly id: number;
  readonly secretKeyBytes: number;
  readonly publicKeyBytes: number;
  readonly ciphertextBytes: number;
  keyPairDerand(sk: Uint8Array): KemKeyPair;
  generate(): KemKeyPair;
  encapsulate(pk: Uint8Array): { sharedSecret: Buffer; ciphertext: Buffer };
  decapsulate(ct: Uint8Array, sk: Uint8Array): Buffer;
}

const KEM_IMPLS: ReadonlyMap<number, KemImpl> = new Map<number, KemImpl>([
  [0x0001, {
    id: 0x0001, secretKeyBytes: XWING.secretKeyBytes, publicKeyBytes: XWING.publicKeyBytes, ciphertextBytes: XWING.ciphertextBytes,
    keyPairDerand: xwingKeyPairDerand, generate: xwingGenerate, encapsulate: xwingEncapsulate, decapsulate: xwingDecapsulate,
  }],
  [0x0002, {
    id: 0x0002, secretKeyBytes: MLKEM1024_P384.secretKeyBytes, publicKeyBytes: MLKEM1024_P384.publicKeyBytes,
    ciphertextBytes: MLKEM1024_P384.ciphertextBytes, keyPairDerand: mlkem1024p384KeyPairDerand, generate: mlkem1024p384Generate,
    encapsulate: mlkem1024p384Encapsulate, decapsulate: mlkem1024p384Decapsulate,
  }],
  [0x0003, {
    id: 0x0003, secretKeyBytes: MLKEM1024.secretKeyBytes, publicKeyBytes: MLKEM1024.publicKeyBytes,
    ciphertextBytes: MLKEM1024.ciphertextBytes, keyPairDerand: mlkem1024KeyPairDerand, generate: mlkem1024Generate,
    encapsulate: mlkem1024Encapsulate, decapsulate: mlkem1024Decapsulate,
  }],
]);

/** Implementation of a KEM suite id; unknown ids are a SUITE error (policy is checked by the caller). */
export function kemImpl(suite: number): KemImpl {
  const k = KEM_IMPLS.get(suite);
  if (!k) throw new UvPqError('SUITE', `unknown/unsupported KEM suite 0x${suite.toString(16)}`);
  return k;
}
