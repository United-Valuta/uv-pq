// Pure PQ suites (CNSA 2.0 end state): KEM 0x0003 ML-KEM-1024, SIG 0x0105 ML-DSA-87. Opt-in; hybrid stays default.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as nc from 'node:crypto';
import * as uv from '../src/index.ts';

const msg = Buffer.from('UV-PQ pure');
const isCode = (c: string) => (e: unknown) => e instanceof uv.UvPqError && e.code === c;

test('pure suites are opt-in: not in DEFAULT_POLICY, only in CNSA2_POLICY', () => {
  assert.ok(!uv.DEFAULT_POLICY.kem.includes(uv.KemSuite.MLKEM1024));
  assert.ok(!uv.DEFAULT_POLICY.sig.includes(uv.SigSuite.MLDSA87));
  assert.deepEqual([...uv.CNSA2_POLICY.kem], [0x0003]);
  assert.deepEqual([...uv.CNSA2_POLICY.sig], [0x0105]);
  assert.deepEqual(uv.profileSuites(uv.Profile.PURE_PQ), { kem: 0x0003, sig: 0x0105, rootSig: 0x0105 });
  // defaults unchanged
  assert.equal(uv.generateKemKey().publicKey.suite, uv.KemSuite.XWING);
});

test('pure ML-DSA-87: sizes, sign/verify, context bound, refused by default policy', () => {
  const k = uv.generateSigKey(uv.SigSuite.MLDSA87);
  assert.equal(k.publicKey.key.length, 2592);
  assert.equal(k.key.length, 32);
  const sig = uv.sign(k, 'uv-pure/sig', msg);
  assert.ok(uv.verify(k.publicKey, 'uv-pure/sig', msg, sig, uv.CNSA2_POLICY));
  assert.ok(!uv.verify(k.publicKey, 'uv-pure/other', msg, sig, uv.CNSA2_POLICY));
  assert.ok(!uv.verify(k.publicKey, 'uv-pure/sig', Buffer.from('UV-PQ purf'), sig, uv.CNSA2_POLICY));
  assert.throws(() => uv.verify(k.publicKey, 'uv-pure/sig', msg, sig), isCode('POLICY'));
  // hybrid signatures are refused under CNSA2_POLICY
  const h = uv.generateSigKey(uv.SigSuite.MLDSA87_ED25519);
  assert.throws(() => uv.verify(h.publicKey, 'x', msg, uv.sign(h, 'x', msg), uv.CNSA2_POLICY), isCode('POLICY'));
});

test('pure ML-DSA-87 is FIPS 204 ML-DSA-87 with context = suite name (OpenSSL verifies the raw component)', () => {
  const k = uv.generateSigKey(uv.SigSuite.MLDSA87);
  const sig = uv.sign(k, 'uv-pure/raw', msg);
  const raw = uv.parseSignature(sig, uv.CNSA2_POLICY).signature;
  assert.equal(raw.length, 4627); // no Ed25519 part
  const spki = Buffer.concat([Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex'), k.publicKey.key]);
  const pub = nc.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const mp = Buffer.concat([
    Buffer.from('UVPQ-v1-SIG\0', 'ascii'), Buffer.from([0x01, 0x05, 'uv-pure/raw'.length]), Buffer.from('uv-pure/raw'),
    nc.createHash('sha512').update(msg).digest(),
  ]);
  assert.ok(nc.verify(null, mp, { key: pub, context: Buffer.from('UVPQ-SIG-MLDSA87') }, raw));
});

test('pure ML-KEM-1024: seal/open, sizes, refused by default policy, implicit rejection', () => {
  const k = uv.generateKemKey(uv.KemSuite.MLKEM1024);
  assert.equal(k.publicKey.key.length, 1568);
  const env = uv.seal(msg, { context: 'uv-pure/msg', recipients: [k.publicKey] });
  assert.deepEqual(uv.open(env, { context: 'uv-pure/msg', keys: [k], policy: uv.CNSA2_POLICY }).plaintext, msg);
  assert.throws(() => uv.open(env, { context: 'uv-pure/msg', keys: [k] }), isCode('POLICY'));
  const other = uv.generateKemKey(uv.KemSuite.MLKEM1024);
  assert.throws(() => uv.open(env, { context: 'uv-pure/msg', keys: [other], policy: uv.CNSA2_POLICY }));
});

test('pure profile end to end: signed envelope under CNSA2_POLICY', () => {
  const r = uv.generateKemKeyForProfile(uv.Profile.PURE_PQ);
  const s = uv.generateSigKeyForProfile(uv.Profile.PURE_PQ);
  assert.equal(r.publicKey.suite, 0x0003);
  assert.equal(s.publicKey.suite, 0x0105);
  const env = uv.seal(msg, { context: 'uv-pure/signed', recipients: [r.publicKey], signer: s });
  const o = uv.open(env, { context: 'uv-pure/signed', keys: [r], policy: uv.CNSA2_POLICY, signers: [s.publicKey], requireSignature: true });
  assert.deepEqual(o.plaintext, msg);
});

test('pure keys at rest: encode/protect work; decoding follows the caller policy (default refuses, CNSA2 accepts)', () => {
  const k = uv.generateSigKey(uv.SigSuite.MLDSA87);
  const kek = new Uint8Array(32).fill(7);
  const blob = uv.protectSecretKey(k, { kek }, 'pure');
  assert.throws(() => uv.unprotectSecretKey(blob, { kek }, uv.Kind.SigSecretKey), isCode('POLICY'));
  assert.equal(uv.unprotectSecretKey(blob, { kek }, uv.Kind.SigSecretKey, uv.CNSA2_POLICY).key.suite, 0x0105);
  assert.equal(uv.decodeSecretKey(uv.encodeSecretKey(k), uv.Kind.SigSecretKey, uv.CNSA2_POLICY).suite, 0x0105);
});
