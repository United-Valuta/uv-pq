// Writes rust/uvpq/src/selftest_kat.bin: the known answers for the power-on self-tests (FIPS 140-3 readiness,
// SELF_TESTS.md). Every answer is computed here by OpenSSL 3.5 (node:crypto), an implementation independent of the
// RustCrypto backend that the Rust self-test checks. Fixed inputs, throwaway keys; no secret of any deployment.
//
// Format: a framed list, record = u32 big-endian length || bytes, in exactly this order:
//   0 sha3-256 msg, 1 digest | 2 sha-512 msg, 3 digest | 4 shake256 msg, 5 out(64)
//   6 hkdf ikm, 7 salt, 8 info, 9 okm(64)
//   10 aes key, 11 nonce, 12 aad, 13 pt, 14 ct||tag
//   15 ml-kem-768 seed(d||z), 16 ek, 17 ct, 18 ss | 19 ml-kem-1024 seed, 20 ek, 21 ct, 22 ss
//   23 ml-dsa-65 xi, 24 pk, 25 msg, 26 ctx, 27 sig | 28 ml-dsa-87 xi, 29 pk, 30 msg, 31 ctx, 32 sig
//   33 slh-dsa-sha2-128s pk, 34 msg, 35 ctx, 36 sig | 37 slh-dsa-sha2-256s pk, 38 msg, 39 ctx, 40 sig
//   41 ed25519 seed, 42 pk, 43 msg, 44 sig
//   45 x25519 sk, 46 peer pk, 47 shared | 48 p-384 scalar(48), 49 peer point(97, SEC1 uncompressed), 50 shared x(48)
//   51 ml-kem-768 implicit-rejection key for record 17 with its first byte flipped | 52 the same for ml-kem-1024 (record 21)
//      (added 2026-12-09: without them the z half of the seed is never exercised)
import * as nc from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { OID, curvePrivate, exportRawPublic, exportRawSlhPrivate, rawPublic, seedPrivate } from '../src/primitives.ts';

const recs: Buffer[] = [];
const rejections: Buffer[] = [];
const put = (...b: Uint8Array[]) => b.forEach((x) => recs.push(Buffer.from(x)));
const fixed = (label: string, n: number) => nc.createHash('shake256', { outputLength: n }).update(`UV-PQ self-test ${label}`).digest();
const msg = Buffer.from('UV-PQ power-on self-test message');

// hashes / XOF / KDF
put(msg, nc.createHash('sha3-256').update(msg).digest());
put(msg, nc.createHash('sha512').update(msg).digest());
put(msg, nc.createHash('shake256', { outputLength: 64 }).update(msg).digest());
const [ikm, salt, info] = [fixed('hkdf ikm', 32), fixed('hkdf salt', 32), Buffer.from('UV-PQ self-test info')];
put(ikm, salt, info, Buffer.from(nc.hkdfSync('sha512', ikm, salt, info, 64)));

// AES-256-GCM
const [key, nonce, aad] = [fixed('aes key', 32), fixed('aes nonce', 12), Buffer.from('UV-PQ self-test aad')];
const c = nc.createCipheriv('aes-256-gcm', key, nonce);
c.setAAD(aad);
const ct = Buffer.concat([c.update(msg), c.final(), c.getAuthTag()]);
put(key, nonce, aad, msg, ct);

// ML-KEM: keygen from (d || z), decapsulation of an OpenSSL-made ciphertext
for (const [oid, ekLen, label] of [[OID.MLKEM768, 1184, 'ml-kem-768'], [OID.MLKEM1024, 1568, 'ml-kem-1024']] as const) {
  const seed = fixed(`${label} seed`, 64);
  const dk = seedPrivate(oid, seed);
  const ek = exportRawPublic(dk, ekLen);
  const { sharedKey, ciphertext } = nc.encapsulate(rawPublic(oid, ek));
  if (!nc.decapsulate(dk, ciphertext).equals(Buffer.from(sharedKey))) throw new Error(`${label} self-check`);
  put(seed, ek, ciphertext, sharedKey);
  const bad = Buffer.from(ciphertext);
  bad[0] ^= 1;
  rejections.push(Buffer.from(nc.decapsulate(dk, bad)));
}

// ML-DSA: keygen from xi, verification of an OpenSSL-made signature (FIPS 204 context = ctx)
for (const [oid, pkLen, label] of [['2.16.840.1.101.3.4.3.18', 1952, 'ml-dsa-65'], ['2.16.840.1.101.3.4.3.19', 2592, 'ml-dsa-87']] as const) {
  const xi = fixed(`${label} xi`, 32);
  const sk = seedPrivate(oid, xi);
  const pk = exportRawPublic(sk, pkLen);
  const ctx = Buffer.from(`UV-PQ self-test ${label}`);
  const sig = nc.sign(null, msg, { key: sk, context: ctx });
  put(xi, pk, msg, ctx, sig);
}

// SLH-DSA: verification of an OpenSSL-made signature
for (const [type, pkLen] of [['slh-dsa-sha2-128s', 32], ['slh-dsa-sha2-256s', 64]] as const) {
  const k = nc.generateKeyPairSync(type);
  const pk = exportRawPublic(k.publicKey, pkLen);
  const ctx = Buffer.from(`UV-PQ self-test ${type}`);
  const sig = nc.sign(null, msg, { key: k.privateKey, context: ctx });
  void exportRawSlhPrivate; // the private key is discarded: only verification is tested
  put(pk, msg, ctx, sig);
}

// Ed25519 (deterministic: a signing KAT), X25519, P-384 ECDH
const edSeed = fixed('ed25519 seed', 32);
const ed = curvePrivate(OID.Ed25519, edSeed);
put(edSeed, exportRawPublic(ed, 32), msg, nc.sign(null, msg, ed));
const xa = fixed('x25519 a', 32);
const xb = curvePrivate(OID.X25519, fixed('x25519 b', 32));
const xbPub = exportRawPublic(xb, 32);
put(xa, xbPub, nc.diffieHellman({ privateKey: curvePrivate(OID.X25519, xa), publicKey: rawPublic(OID.X25519, xbPub) }));
const pa = nc.createECDH('secp384r1');
const scalar = fixed('p384 a', 48);
pa.setPrivateKey(scalar);
const pb = nc.createECDH('secp384r1');
pb.generateKeys();
const peer = pb.getPublicKey(null, 'uncompressed');
put(scalar, peer, pa.computeSecret(peer));

put(...rejections);

const out = Buffer.concat(recs.flatMap((r) => [Buffer.from([r.length >>> 24, (r.length >>> 16) & 255, (r.length >>> 8) & 255, r.length & 255]), r]));
const file = path.join(import.meta.dirname, '..', '..', 'rust', 'uvpq', 'src', 'selftest_kat.bin');
fs.writeFileSync(file, out);
console.log(`wrote ${file}: ${recs.length} records, ${out.length} bytes, sha256 ${nc.createHash('sha256').update(out).digest('hex')}`);
