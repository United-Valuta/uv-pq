// Opt-in EU strict policy (docs/EU_PROFILE.md): hybrid suites whose components ECCG ACM v3.0 lists.
// 0x0103 (SLH-DSA-128s, ACM v3 Note 53) and the standalone 0x0003/0x0105 are refused fail-closed (POLICY).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';

const msg = Buffer.from('UV-PQ eu');
const isCode = (c: string) => (e: unknown) => e instanceof uv.UvPqError && e.code === c;

test('EU_STRICT_POLICY is opt-in; DEFAULT_POLICY unchanged', () => {
  assert.deepEqual([...uv.EU_STRICT_POLICY.kem], [0x0001, 0x0002]);
  assert.deepEqual([...uv.EU_STRICT_POLICY.sig], [0x0101, 0x0102, 0x0104]);
  assert.deepEqual([...uv.EU_STRICT_POLICY.aead], [0x0201]);
  assert.ok(uv.DEFAULT_POLICY.sig.includes(uv.SigSuite.SLHDSA128S_ED25519), 'default still accepts 0x0103');
  assert.equal(uv.generateKemKey().publicKey.suite, uv.KemSuite.XWING);
});

test('SLH-DSA-128s signature refused under EU_STRICT_POLICY, valid under default', () => {
  const k = uv.generateSigKey(uv.SigSuite.SLHDSA128S_ED25519);
  const sig = uv.sign(k, 'uv-eu/doc', msg);
  assert.ok(uv.verify(k.publicKey, 'uv-eu/doc', msg, sig));
  assert.throws(() => uv.verify(k.publicKey, 'uv-eu/doc', msg, sig, uv.EU_STRICT_POLICY), isCode('POLICY'));
});

test('envelope signed with 0x0103 refused under EU_STRICT_POLICY', () => {
  const r = uv.generateKemKey();
  const s = uv.generateSigKey(uv.SigSuite.SLHDSA128S_ED25519);
  const env = uv.seal(msg, { context: 'uv-eu/msg', recipients: [r.publicKey], signer: s });
  const opts = { context: 'uv-eu/msg', keys: [r], signers: [s.publicKey], requireSignature: true };
  assert.deepEqual(uv.open(env, opts).plaintext, msg);
  assert.throws(() => uv.open(env, { ...opts, policy: uv.EU_STRICT_POLICY }), isCode('POLICY'));
});

test('standalone ML-KEM-1024 and ML-DSA-87 refused under EU_STRICT_POLICY', () => {
  const k = uv.generateKemKey(uv.KemSuite.MLKEM1024);
  const env = uv.seal(msg, { context: 'uv-eu/pure', recipients: [k.publicKey] });
  assert.throws(() => uv.open(env, { context: 'uv-eu/pure', keys: [k], policy: uv.EU_STRICT_POLICY }), isCode('POLICY'));
  const s = uv.generateSigKey(uv.SigSuite.MLDSA87);
  assert.throws(() => uv.verify(s.publicKey, 'x', msg, uv.sign(s, 'x', msg), uv.EU_STRICT_POLICY), isCode('POLICY'));
});

test('agreed hybrid suites work under EU_STRICT_POLICY', () => {
  for (const kem of [uv.KemSuite.XWING, uv.KemSuite.MLKEM1024_P384]) {
    const r = uv.generateKemKey(kem);
    for (const sig of [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.MLDSA87_ED25519, uv.SigSuite.SLHDSA256S_ED25519]) {
      const s = uv.generateSigKey(sig);
      const env = uv.seal(msg, { context: 'uv-eu/ok', recipients: [r.publicKey], signer: s });
      const o = uv.open(env, { context: 'uv-eu/ok', keys: [r], policy: uv.EU_STRICT_POLICY, signers: [s.publicKey], requireSignature: true });
      assert.deepEqual(o.plaintext, msg, `kem ${kem} sig ${sig}`);
    }
  }
});
