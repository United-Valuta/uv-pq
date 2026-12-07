// Thin adapters over node:crypto (OpenSSL >= 3.5). NO cryptographic
// primitive is implemented here: this file only converts raw UV-PQ key bytes
// to/from the DER containers OpenSSL expects (RFC 8410, RFC 9814 and the
// LAMPS ML-KEM / ML-DSA "seed" private key form) and calls OpenSSL.

import * as nc from 'node:crypto';
import { UvPqError } from './encoding.ts';

export const OID = {
  X25519: '1.3.101.110',
  Ed25519: '1.3.101.112',
  MLKEM768: '2.16.840.1.101.3.4.4.2',
  MLKEM1024: '2.16.840.1.101.3.4.4.3',
} as const;

const MIN_OPENSSL = [3, 5, 0];

/** Fail closed if the runtime's OpenSSL lacks the FIPS 203/204/205 algorithms. */
export function assertBackend(): void {
  const v = (process.versions.openssl ?? '0.0.0').split(/[.-]/).map((x) => parseInt(x, 10));
  for (let i = 0; i < 3; i++) {
    if ((v[i] ?? 0) > MIN_OPENSSL[i]) return;
    if ((v[i] ?? 0) < MIN_OPENSSL[i]) throw new UvPqError('BACKEND', `OpenSSL ${process.versions.openssl} < 3.5.0`);
  }
  if (typeof nc.encapsulate !== 'function') throw new UvPqError('BACKEND', 'node:crypto.encapsulate missing');
}

export function backendInfo(): { node: string; openssl: string } {
  return { node: process.versions.node, openssl: process.versions.openssl };
}

// ---- minimal DER writer (only what the containers need) -------------------

function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag: number, body: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), Buffer.from(body)]);
}
function oid(dotted: string): Buffer {
  const parts = dotted.split('.').map((x) => parseInt(x, 10));
  const out: number[] = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) {
    const stack: number[] = [p & 0x7f];
    let q = p >>> 7;
    while (q > 0) {
      stack.unshift((q & 0x7f) | 0x80);
      q >>>= 7;
    }
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}
const algId = (o: string) => tlv(0x30, oid(o));

/** PKCS#8 with privateKey = OCTET STRING(inner). */
function pkcs8(o: string, inner: Uint8Array): Buffer {
  return tlv(0x30, Buffer.concat([Buffer.from([0x02, 0x01, 0x00]), algId(o), tlv(0x04, inner)]));
}
function spki(o: string, pub: Uint8Array): Buffer {
  return tlv(0x30, Buffer.concat([algId(o), tlv(0x03, Buffer.concat([Buffer.from([0]), Buffer.from(pub)]))]));
}

// ---- key import -----------------------------------------------------------

/** RFC 8410: CurvePrivateKey ::= OCTET STRING (32). */
export function curvePrivate(o: string, seed32: Uint8Array): nc.KeyObject {
  if (seed32.length !== 32) throw new UvPqError('KEY', 'curve secret must be 32 bytes');
  return nc.createPrivateKey({ key: pkcs8(o, tlv(0x04, seed32)), format: 'der', type: 'pkcs8' });
}
/** ML-KEM / ML-DSA private key in the seed form: [0] IMPLICIT OCTET STRING. */
export function seedPrivate(o: string, seed: Uint8Array): nc.KeyObject {
  return nc.createPrivateKey({ key: pkcs8(o, tlv(0x80, seed)), format: 'der', type: 'pkcs8' });
}
/** SLH-DSA (RFC 9814): privateKey OCTET STRING holds the raw 4n-byte key. */
export function rawPrivate(o: string, sk: Uint8Array): nc.KeyObject {
  return nc.createPrivateKey({ key: pkcs8(o, sk), format: 'der', type: 'pkcs8' });
}
export function rawPublic(o: string, pub: Uint8Array): nc.KeyObject {
  return nc.createPublicKey({ key: spki(o, pub), format: 'der', type: 'spki' });
}

/** Raw public key bytes (BIT STRING payload) of a key object of known size. */
export function exportRawPublic(k: nc.KeyObject, size: number): Buffer {
  const pub = k.type === 'private' ? nc.createPublicKey(k) : k;
  const der = pub.export({ format: 'der', type: 'spki' });
  return Buffer.from(der.subarray(der.length - size));
}
/** Raw SLH-DSA secret (tail of the PKCS#8 container). */
export function exportRawSlhPrivate(k: nc.KeyObject, size: number): Buffer {
  const der = k.export({ format: 'der', type: 'pkcs8' });
  return Buffer.from(der.subarray(der.length - size));
}

// ---- hashes / KDF / AEAD --------------------------------------------------

export const sha3_256 = (...parts: Uint8Array[]): Buffer => {
  const h = nc.createHash('sha3-256');
  for (const p of parts) h.update(p);
  return h.digest();
};
export const sha512 = (...parts: Uint8Array[]): Buffer => {
  const h = nc.createHash('sha512');
  for (const p of parts) h.update(p);
  return h.digest();
};
export const shake256 = (data: Uint8Array, outLen: number): Buffer =>
  nc.createHash('shake256', { outputLength: outLen }).update(data).digest();

/** HKDF-SHA-512 (RFC 5869). */
export function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, len: number): Buffer {
  return Buffer.from(nc.hkdfSync('sha512', ikm, salt, info, len));
}

export const randomBytes = (n: number): Buffer => nc.randomBytes(n);

export function aesGcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Buffer {
  const c = nc.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  c.setAAD(aad);
  return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
}
export function aesGcmOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Buffer {
  if (ct.length < 16) throw new UvPqError('AUTH', 'ciphertext too short');
  const d = nc.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(ct.subarray(ct.length - 16));
  try {
    return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  } catch {
    throw new UvPqError('AUTH', 'authentication failed');
  }
}

export function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && nc.timingSafeEqual(a, b);
}

export function wipe(...bufs: Uint8Array[]): void {
  for (const b of bufs) b.fill(0);
}
