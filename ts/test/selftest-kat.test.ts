// The self-test known answers (rust/uvpq/src/selftest_kat.bin) are well-formed and re-check against OpenSSL here.
// The Rust self-test checks the same file against RustCrypto (rust/uvpq/tests/selftest.rs, CI).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as nc from 'node:crypto';
import * as fs from 'node:fs';
import { OID, curvePrivate, rawPublic, seedPrivate } from '../src/primitives.ts';

const kat = fs.readFileSync(new URL('../../rust/uvpq/src/selftest_kat.bin', import.meta.url));
const k: Buffer[] = [];
for (let at = 0; at < kat.length; ) {
  const n = kat.readUInt32BE(at);
  k.push(kat.subarray(at + 4, at + 4 + n));
  at += 4 + n;
}

test('self-test data: 53 records, exact length', () => {
  assert.equal(k.length, 53);
  assert.equal(k.reduce((a, r) => a + 4 + r.length, 0), kat.length);
});

test('self-test data re-checks against OpenSSL 3.5', () => {
  assert.deepEqual(nc.createHash('sha3-256').update(k[0]).digest(), k[1]);
  assert.deepEqual(nc.createHash('sha512').update(k[2]).digest(), k[3]);
  assert.deepEqual(nc.createHash('shake256', { outputLength: 64 }).update(k[4]).digest(), k[5]);
  assert.deepEqual(Buffer.from(nc.hkdfSync('sha512', k[6], k[7], k[8], 64)), k[9]);
  const d = nc.createDecipheriv('aes-256-gcm', k[10], k[11]);
  d.setAAD(k[12]);
  d.setAuthTag(k[14].subarray(k[14].length - 16));
  assert.deepEqual(Buffer.concat([d.update(k[14].subarray(0, k[14].length - 16)), d.final()]), k[13]);
  assert.deepEqual(nc.decapsulate(seedPrivate(OID.MLKEM768, k[15]), k[17]), k[18]);
  assert.deepEqual(nc.decapsulate(seedPrivate(OID.MLKEM1024, k[19]), k[21]), k[22]);
  // Implicit rejection (FIPS 203 Alg. 18): a corrupted ciphertext decapsulates to SHAKE256(z || c, 32), z = seed[32..64].
  // The Rust self-test computes the same expectation; this confirms the formula against OpenSSL.
  // Records 51/52 hold that key for the KAT ciphertext with its first byte flipped.
  for (const [oid, seed, ct, rej] of [[OID.MLKEM768, k[15], k[17], k[51]], [OID.MLKEM1024, k[19], k[21], k[52]]] as const) {
    const bad = Buffer.from(ct);
    bad[0] ^= 1;
    const want = nc.createHash('shake256', { outputLength: 32 }).update(Buffer.concat([seed.subarray(32), bad])).digest();
    assert.deepEqual(nc.decapsulate(seedPrivate(oid, seed), bad), want);
    assert.deepEqual(rej, want);
  }
  assert.ok(nc.verify(null, k[25], { key: rawPublic('2.16.840.1.101.3.4.3.18', k[24]), context: k[26] }, k[27]));
  assert.ok(nc.verify(null, k[30], { key: rawPublic('2.16.840.1.101.3.4.3.19', k[29]), context: k[31] }, k[32]));
  assert.ok(nc.verify(null, k[34], { key: rawPublic('2.16.840.1.101.3.4.3.20', k[33]), context: k[35] }, k[36]));
  assert.ok(nc.verify(null, k[38], { key: rawPublic('2.16.840.1.101.3.4.3.24', k[37]), context: k[39] }, k[40]));
  assert.deepEqual(nc.sign(null, k[43], curvePrivate(OID.Ed25519, k[41])), k[44]);
  assert.deepEqual(nc.diffieHellman({ privateKey: curvePrivate(OID.X25519, k[45]), publicKey: rawPublic(OID.X25519, k[46]) }), k[47]);
  const p = nc.createECDH('secp384r1');
  p.setPrivateKey(k[48]);
  assert.deepEqual(p.computeSecret(k[49]), k[50]);
});
