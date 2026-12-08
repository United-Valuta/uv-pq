// Research round 2026-12-08 (research/PQ_FRONTRUNNER_2026-12.md): regression tests for the
// implementation-security checks the round added. Same behaviour in rust/uvpq/tests/research.rs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';
import { keyId } from '../src/objects.ts';

const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code;
  }
  return 'NO_ERROR';
};
const pub = (suite: number, key: Buffer): uv.PublicKey => ({ kind: uv.Kind.KemPublicKey, suite, key, kid: keyId(uv.Kind.KemPublicKey, suite, key) });

// R-02: FIPS 203 §7.2 encapsulation-key modulus check on BOTH KEM suites (the ML-KEM part is
// the first 1184 / 1568 bytes). Untrusted public keys must be refused, never encapsulated to.
test('R-02 ML-KEM modulus check: a coefficient >= q is refused for X-Wing and MLKEM1024-P384', () => {
  for (const suite of [uv.KemSuite.XWING, uv.KemSuite.MLKEM1024_P384]) {
    const good = Buffer.from(uv.generateKemKey(suite).publicKey.key);
    assert.equal(code(() => uv.seal(Buffer.from('x'), { context: 'r02', recipients: [pub(suite, good)] })), 'NO_ERROR');
    for (const at of [0, 600]) { // first coefficient, and one in the middle of the vector
      const bad = Buffer.from(good);
      bad[at] = 0xff; // 12-bit coefficient 0x?FF -> with the next nibble set: 0xFFF = 4095 >= 3329
      bad[at + 1] |= 0x0f;
      assert.equal(code(() => uv.seal(Buffer.from('x'), { context: 'r02', recipients: [pub(suite, bad)] })), 'KEY', `suite ${suite} byte ${at}`);
    }
  }
});

// R-03: secret keys are stored as seeds; the public key is always re-derived on import, so
// there is no API that signs with a caller-supplied public key (Ed25519 double-public-key
// oracle, CVE-2022-50237 class). A decoded key whose public half was swapped is impossible.
test('R-03 decoded signing keys re-derive their public key (no caller-supplied public key)', () => {
  const a = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const b = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const back = uv.decodeSecretKey(uv.encodeSecretKey(a), uv.Kind.SigSecretKey);
  assert.ok(back.publicKey.key.equals(a.publicKey.key));
  assert.ok(!back.publicKey.key.equals(b.publicKey.key));
  // A hand-built object pairing a's secret with b's public key cannot produce a signature.
  assert.equal(code(() => uv.sign({ ...a, publicKey: b.publicKey }, 'r03', Buffer.from('m'))), 'BACKEND');
});

// R-06: RFC 10073 composite ML-DSA (id-MLDSA65-Ed25519-SHA512) interop export.
test('R-06 RFC 10073 composite: sizes, independent recomputation of both components, tamper and cross-format refusal', async () => {
  const nc = await import('node:crypto');
  const A = uv.MLDSA65_ED25519_SHA512;
  const kp = uv.compositeGenerate();
  assert.equal(kp.publicKey.length, 1984); // RFC 10073 Table 6
  assert.equal(kp.secretKey.length, 64);
  const m = Buffer.from('The quick brown fox jumps over the lazy dog.');
  const sig = uv.compositeSign(kp, m);
  assert.equal(sig.length, 3373);
  assert.ok(uv.compositeVerify(A, kp.publicKey, m, sig));

  // Recompute M' from the RFC text, independently of composite.ts, and check each component.
  const mp = Buffer.concat([
    Buffer.from('436F6D706F73697465416C676F726974686D5369676E61747572657332303235', 'hex'),
    Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512'),
    Buffer.from([0]),
    nc.createHash('sha512').update(m).digest(),
  ]);
  assert.ok(mp.equals(uv.compositeMessageRepresentative(A, m)));
  const spki = (oid: string, raw: Buffer) => {
    const der = (t: number, b: Buffer) => Buffer.concat([Buffer.from([t]), b.length < 128 ? Buffer.from([b.length]) : Buffer.from([0x82, b.length >> 8, b.length & 0xff]), b]);
    const oidBytes = oid === '1.3.101.112' ? Buffer.from([0x2b, 0x65, 0x70]) : Buffer.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
    return nc.createPublicKey({ key: der(0x30, Buffer.concat([der(0x30, der(0x06, oidBytes)), der(0x03, Buffer.concat([Buffer.from([0]), raw]))])), format: 'der', type: 'spki' });
  };
  assert.ok(nc.verify(null, mp, { key: spki('ml-dsa-65', kp.publicKey.subarray(0, 1952)), context: Buffer.from('COMPSIG-MLDSA65-Ed25519-SHA512') }, sig.subarray(0, 3309)));
  assert.ok(nc.verify(null, mp, spki('1.3.101.112', kp.publicKey.subarray(1952)), sig.subarray(3309)));

  // Context, tamper, lengths.
  const ctx = Buffer.from('uv-interop');
  const sc = uv.compositeSign(kp, m, ctx);
  assert.ok(uv.compositeVerify(A, kp.publicKey, m, sc, ctx));
  assert.ok(!uv.compositeVerify(A, kp.publicKey, m, sc));
  for (const at of [0, 3308, 3309, 3372]) {
    const t = Buffer.from(sig);
    t[at] ^= 1;
    assert.ok(!uv.compositeVerify(A, kp.publicKey, m, t), `flip at ${at}`);
  }
  assert.ok(!uv.compositeVerify(A, kp.publicKey, m, sig.subarray(1)));
  assert.equal(code(() => uv.compositeSign(kp, m, Buffer.alloc(256))), 'ENCODE');

  // Same key bytes as UV 0x0101, but the formats never accept each other's signatures.
  const { sigSign, sigVerify } = await import('../src/sig.ts');
  const uvSig = sigSign({ suite: uv.SigSuite.MLDSA65_ED25519, secretKey: kp.secretKey }, Buffer.alloc(0), m);
  assert.ok(sigVerify(uv.SigSuite.MLDSA65_ED25519, kp.publicKey, Buffer.alloc(0), m, uvSig));
  assert.ok(!uv.compositeVerify(A, kp.publicKey, m, uvSig));
  assert.ok(!sigVerify(uv.SigSuite.MLDSA65_ED25519, kp.publicKey, Buffer.alloc(0), m, sig));
});

// R-07: category-5 policy refuses category-3 / category-1 suites, accepts category-5 objects.
test('R-07 CAT5_POLICY: cat-5 envelopes and signatures pass, X-Wing / ML-DSA-65 / SLH-DSA-128s are refused (POLICY)', () => {
  const P = uv.CAT5_POLICY;
  const k5 = uv.generateKemKey(uv.KemSuite.MLKEM1024_P384);
  const k3 = uv.generateKemKey(uv.KemSuite.XWING);
  const s5 = uv.generateSigKey(uv.SigSuite.MLDSA87_ED25519);
  const s3 = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const e5 = uv.seal(Buffer.from('x'), { context: 'r07', recipients: [k5.publicKey], signer: s5 });
  assert.equal(uv.open(e5, { context: 'r07', keys: [k5], signers: [s5.publicKey], policy: P }).plaintext.toString(), 'x');
  const e3 = uv.seal(Buffer.from('x'), { context: 'r07', recipients: [k3.publicKey] });
  assert.equal(code(() => uv.open(e3, { context: 'r07', keys: [k3], policy: P })), 'POLICY');
  assert.ok(uv.verify(s5.publicKey, 'r07', Buffer.from('m'), uv.sign(s5, 'r07', Buffer.from('m')), P));
  assert.equal(code(() => uv.verify(s3.publicKey, 'r07', Buffer.from('m'), uv.sign(s3, 'r07', Buffer.from('m')), P)), 'POLICY');
  assert.deepEqual([...P.kem], [0x0002]);
  assert.deepEqual([...P.sig], [0x0102, 0x0104]);
});
