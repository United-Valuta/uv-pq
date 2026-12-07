// OpenSSL 3.5 (this library's backend) must agree byte-for-byte with liboqs 0.16.0
// on deterministic ML-KEM keygen/decapsulation and ML-DSA keygen, and accept
// liboqs ML-DSA / SLH-DSA signatures. Vectors: ../../vectors/liboqs-0.16.0-crosscheck.json
// (regenerate: python -I crosscheck/liboqs_crosscheck.py generate <liboqs.dll> <out>).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as nc from 'node:crypto';
import { readFileSync } from 'node:fs';
import { exportRawPublic, rawPrivate, rawPublic, seedPrivate } from '../src/primitives.ts';

const v = JSON.parse(readFileSync(new URL('../../vectors/liboqs-0.16.0-crosscheck.json', import.meta.url), 'utf8'));
const h = (s: string) => Buffer.from(s, 'hex');
const KEM_OID: Record<string, [string, number]> = {
  ml_kem_768: ['2.16.840.1.101.3.4.4.2', 1184],
  ml_kem_1024: ['2.16.840.1.101.3.4.4.3', 1568],
};
const SIG_OID: Record<string, [string, number]> = {
  ml_dsa_65: ['2.16.840.1.101.3.4.3.18', 1952],
  ml_dsa_87: ['2.16.840.1.101.3.4.3.19', 2592],
  slh_dsa_pure_sha2_128s: ['2.16.840.1.101.3.4.3.20', 32],
};

test(`liboqs ${v.liboqs}: ML-KEM keygen(d||z) and decaps agree with OpenSSL`, () => {
  assert.ok(v.kem.length >= 12);
  for (const c of v.kem) {
    const [oid, pkLen] = KEM_OID[c.alg];
    const sk = seedPrivate(oid, h(c.dz));
    assert.equal(exportRawPublic(sk, pkLen).toString('hex'), c.pk, `${c.alg} pk`);
    assert.equal(nc.decapsulate(sk, h(c.ct)).toString('hex'), c.ss, `${c.alg} ss`);
  }
});

test(`liboqs ${v.liboqs}: ML-DSA keygen(xi) agrees; ML-DSA/SLH-DSA signatures verify in OpenSSL`, () => {
  assert.ok(v.sig.length >= 8);
  for (const c of v.sig) {
    const [oid, pkLen] = SIG_OID[c.alg];
    if (c.xi) assert.equal(exportRawPublic(seedPrivate(oid, h(c.xi)), pkLen).toString('hex'), c.pk, `${c.alg} keygen`);
    if (c.sk) assert.equal(exportRawPublic(rawPrivate(oid, h(c.sk)), pkLen).toString('hex'), c.pk, `${c.alg} pk from sk`);
    const pub = rawPublic(oid, h(c.pk));
    assert.equal(nc.verify(null, h(c.msg), { key: pub, context: h(c.ctx) }, h(c.sig)), true, `${c.alg} verify`);
    const bad = h(c.sig);
    bad[100] ^= 1;
    assert.equal(nc.verify(null, h(c.msg), { key: pub, context: h(c.ctx) }, bad), false, `${c.alg} tamper`);
  }
});
