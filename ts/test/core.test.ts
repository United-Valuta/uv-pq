import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { xwingDecapsulate, xwingKeyPairDerand } from '../src/kem.ts';

const hex = (s: string) => Buffer.from(s, 'hex');
const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code;
  }
  return 'NO_ERROR';
};

test('backend: OpenSSL >= 3.5 with FIPS 203/204/205', () => {
  uv.assertBackend();
});

test('X-Wing draft-11 vector 1: keygen and decapsulation match', () => {
  const v = JSON.parse(readFileSync(new URL('../../vectors/xwing-draft11-vector1.json', import.meta.url), 'utf8'));
  const kp = xwingKeyPairDerand(hex(v.seed));
  assert.equal(kp.publicKey.toString('hex'), v.pk);
  assert.equal(xwingDecapsulate(hex(v.ct), hex(v.sk)).toString('hex'), v.ss);
});

test('X-Wing roundtrip and implicit rejection', () => {
  const kp = uv.xwingGenerate();
  const { sharedSecret, ciphertext } = uv.xwingEncapsulate(kp.publicKey);
  assert.deepEqual(uv.xwingDecapsulate(ciphertext, kp.secretKey), sharedSecret);
  const bad = Buffer.from(ciphertext);
  bad[10] ^= 1; // ML-KEM part: implicit rejection gives a different secret, no error
  assert.notDeepEqual(uv.xwingDecapsulate(bad, kp.secretKey), sharedSecret);
});

for (const suite of [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.MLDSA87_ED25519, uv.SigSuite.SLHDSA128S_ED25519]) {
  test(`hybrid signature 0x${suite.toString(16)}: sign/verify, context and tamper`, () => {
    const k = uv.generateSigKey(suite);
    const msg = Buffer.from('release manifest v1');
    const sig = uv.sign(k, 'uv-release/windows', msg);
    assert.equal(uv.verify(k.publicKey, 'uv-release/windows', msg, sig), true);
    assert.equal(uv.verify(k.publicKey, 'uv-release/android', msg, sig), false, 'other context');
    assert.equal(uv.verify(k.publicKey, 'uv-release/windows', Buffer.from('other'), sig), false, 'other message');
    const other = uv.generateSigKey(suite);
    assert.equal(uv.verify(other.publicKey, 'uv-release/windows', msg, sig), false, 'other key');
    // Breaking EITHER component must fail (AND, not OR).
    const p = uv.parseSignature(sig);
    for (const off of [5, p.signature.length - 5]) {
      const t = Buffer.from(sig);
      t[t.length - p.signature.length + off] ^= 0x40;
      assert.equal(uv.verify(k.publicKey, 'uv-release/windows', msg, t), false, `tamper @${off}`);
    }
  });
}

test('signature from secret round-trips through encoding', () => {
  const k = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const k2 = uv.decodeSecretKey(uv.encodeSecretKey(k), uv.Kind.SigSecretKey);
  assert.deepEqual(k2.publicKey.key, k.publicKey.key);
  const pub = uv.decodePublicKey(uv.encodePublicKey(k.publicKey), uv.Kind.SigPublicKey);
  assert.deepEqual(pub.kid, k.publicKey.kid);
  assert.equal(uv.verify(pub, 'c', Buffer.from('m'), uv.sign(k2, 'c', Buffer.from('m'))), true);
});

test('envelope: multi-recipient, sizes around chunk boundaries', () => {
  const a = uv.generateKemKey();
  const b = uv.generateKemKey();
  for (const n of [0, 1, 65535, 65536, 65537, 3 * 65536]) {
    const pt = Buffer.alloc(n, 7);
    const env = uv.seal(pt, { context: 'uv-test/file', recipients: [a.publicKey, b.publicKey] });
    assert.deepEqual(uv.open(env, { context: 'uv-test/file', keys: [a] }).plaintext, pt, `a n=${n}`);
    assert.deepEqual(uv.open(env, { context: 'uv-test/file', keys: [b] }).plaintext, pt, `b n=${n}`);
  }
});

test('envelope: wrong key, wrong context, tamper, truncation, extension', () => {
  const a = uv.generateKemKey();
  const pt = Buffer.alloc(200000, 1);
  const env = uv.seal(pt, { context: 'uv-mail/body', recipients: [a.publicKey] });
  assert.equal(code(() => uv.open(env, { context: 'uv-mail/body', keys: [uv.generateKemKey()] })), 'NO_KEY');
  assert.equal(code(() => uv.open(env, { context: 'uv-backup/archive', keys: [a] })), 'CONTEXT');
  const t = Buffer.from(env);
  t[t.length - 100] ^= 1;
  assert.equal(code(() => uv.open(t, { context: 'uv-mail/body', keys: [a] })), 'AUTH');
  // Drop the final chunk record (4-byte length + ciphertext of 200000 - 3*65536 + 16 bytes).
  const lastLen = 200000 - 3 * 65536 + 16 + 4;
  assert.equal(code(() => uv.open(env.subarray(0, env.length - lastLen), { context: 'uv-mail/body', keys: [a] })), 'AUTH');
  const ext = Buffer.concat([env, Buffer.from([0, 0, 0, 16]), Buffer.alloc(16)]);
  assert.equal(code(() => uv.open(ext, { context: 'uv-mail/body', keys: [a] })), 'AUTH');
  // Core tamper: flip a salt byte (header 8 + flags + chunk + ctxlen + ctx)
  const c = Buffer.from(env);
  c[8 + 2 + 1 + 'uv-mail/body'.length + 3] ^= 1;
  assert.equal(code(() => uv.open(c, { context: 'uv-mail/body', keys: [a] })), 'NO_KEY');
});

test('envelope: downgrade/agility guards fail closed', () => {
  const a = uv.generateKemKey();
  const env = uv.seal(Buffer.from('x'), { context: 'c', recipients: [a.publicKey] });
  assert.equal(env[4], 2, 'v2 envelopes are written by default');
  const v = Buffer.from(env);
  v[4] = 3; // unknown version
  assert.equal(code(() => uv.open(v, { context: 'c', keys: [a] })), 'VERSION');
  // Version downgrade v2 -> v1 and upgrade v1 -> v2 by rewriting the header byte both fail closed.
  const down = Buffer.from(env);
  down[4] = 1;
  assert.notEqual(code(() => uv.open(down, { context: 'c', keys: [a] })), 'NO_ERROR');
  const env1 = uv.seal(Buffer.from('x'), { context: 'c', recipients: [a.publicKey], version: 1 });
  assert.equal(env1[4], 1);
  assert.equal(uv.open(env1, { context: 'c', keys: [a], allowV1: true }).version, 1);
  const up = Buffer.from(env1);
  up[4] = 2;
  assert.notEqual(code(() => uv.open(up, { context: 'c', keys: [a] })), 'NO_ERROR');
  const s = Buffer.from(env);
  s.writeUInt16BE(uv.AeadSuite.XCHACHA20POLY1305_RESERVED, 6);
  assert.equal(code(() => uv.open(s, { context: 'c', keys: [a] })), 'SUITE');
  const strict = { kem: [uv.KemSuite.XWING], sig: [], aead: [] };
  assert.equal(code(() => uv.open(env, { context: 'c', keys: [a], policy: strict })), 'POLICY');
  const k = Buffer.from(env);
  const stanzaKem = 8 + 2 + 1 + 1 + 32 + 32 + 2; // v2 core: ... salt (32) | commitment (32)
  k.writeUInt16BE(0x00ff, stanzaKem); // unassigned KEM suite id
  assert.equal(code(() => uv.open(k, { context: 'c', keys: [a] })), 'SUITE');
  const pure = Buffer.from(env);
  pure.writeUInt16BE(uv.KemSuite.MLKEM1024, stanzaKem); // assigned since preview.10 but opt-in: refused by DEFAULT_POLICY
  assert.equal(code(() => uv.open(pure, { context: 'c', keys: [a] })), 'POLICY');
  const m = Buffer.from(env);
  m.writeUInt16BE(uv.KemSuite.MLKEM1024_P384, stanzaKem); // known suite, X-Wing-sized ciphertext
  assert.equal(code(() => uv.open(m, { context: 'c', keys: [a] })), 'DECODE');
  const onlyXwing = { kem: [uv.KemSuite.XWING], sig: [...uv.DEFAULT_POLICY.sig], aead: [...uv.DEFAULT_POLICY.aead] };
  assert.equal(code(() => uv.open(m, { context: 'c', keys: [a], policy: onlyXwing })), 'POLICY');
});

test('envelope: signed seal (sign-then-encrypt)', () => {
  const a = uv.generateKemKey();
  const s = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const env = uv.seal(Buffer.from('hello'), { context: 'uvchat/message', recipients: [a.publicKey], signer: s });
  const o = uv.open(env, { context: 'uvchat/message', keys: [a], signers: [s.publicKey], requireSignature: true });
  assert.equal(o.plaintext.toString(), 'hello');
  assert.deepEqual(o.signer?.kid, s.publicKey.kid);
  assert.equal(code(() => uv.open(env, { context: 'uvchat/message', keys: [a] })), 'SIGNER_UNKNOWN');
  const unsigned = uv.seal(Buffer.from('hello'), { context: 'uvchat/message', recipients: [a.publicKey] });
  assert.equal(code(() => uv.open(unsigned, { context: 'uvchat/message', keys: [a], requireSignature: true })), 'UNSIGNED');
});

test('rotation: rewrap moves stored data to a new key without touching the payload', () => {
  const ring = new uv.Keyring();
  const k1 = uv.generateKemKey();
  ring.add(k1);
  const env = uv.seal(Buffer.alloc(150000, 9), { context: 'uv-cloud/object', recipients: [k1.publicKey] });
  const k2 = uv.generateKemKey();
  ring.add(k2); // k1 becomes decrypt-only
  assert.deepEqual(ring.active(uv.Kind.KemSecretKey).publicKey.kid, k2.publicKey.kid);
  const moved = uv.rewrap(env, { using: ring.usable(uv.Kind.KemSecretKey), add: [k2.publicKey], remove: [k1.publicKey.kid] });
  assert.deepEqual(moved.subarray(moved.length - 150000), env.subarray(env.length - 150000), 'payload bytes unchanged');
  ring.retire(k1.publicKey.kid);
  assert.equal(uv.open(moved, { context: 'uv-cloud/object', keys: ring.usable(uv.Kind.KemSecretKey) }).plaintext.length, 150000);
  assert.equal(code(() => uv.open(moved, { context: 'uv-cloud/object', keys: [k1] })), 'NO_KEY');
});

test('rotation statements: authority + proof of possession', () => {
  const authority = uv.generateSigKey(uv.SigSuite.SLHDSA128S_ED25519);
  const oldS = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const newS = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const st = uv.issueRotation({
    authority, oldKey: oldS.publicKey, newKey: newS.publicKey, newSecret: newS,
    issuedAtMs: 1_800_000_000_000n, oldKeyNotAfterMs: 1_800_086_400_000n, reason: uv.RotationReason.Scheduled,
  });
  const r = uv.verifyRotation(st, authority.publicKey);
  assert.deepEqual(r.newKey.kid, newS.publicKey.kid);
  assert.equal(code(() => uv.verifyRotation(st, uv.generateSigKey(uv.SigSuite.SLHDSA128S_ED25519).publicKey)), 'BAD_SIGNATURE');
  assert.equal(code(() => uv.issueRotation({
    authority, oldKey: oldS.publicKey, newKey: newS.publicKey,
    issuedAtMs: 1n, oldKeyNotAfterMs: 2n, reason: 1,
  })), 'KEY');
  const k1 = uv.generateKemKey();
  const k2 = uv.generateKemKey();
  const kst = uv.issueRotation({ authority, oldKey: k1.publicKey, newKey: k2.publicKey, issuedAtMs: 1n, oldKeyNotAfterMs: 2n, reason: 3 });
  assert.equal(uv.verifyRotation(kst, authority.publicKey).newKey.kind, uv.Kind.KemPublicKey);
});

test('protected secret keys: KEK and passphrase', () => {
  const k = uv.generateKemKey();
  const kek = Buffer.alloc(32, 3);
  const blob = uv.protectSecretKey(k, { kek }, 'mailbox-1');
  const back = uv.unprotectSecretKey(blob, { kek }, uv.Kind.KemSecretKey);
  assert.equal(back.label, 'mailbox-1');
  assert.deepEqual(back.key.publicKey.kid, k.publicKey.kid);
  assert.equal(code(() => uv.unprotectSecretKey(blob, { kek: Buffer.alloc(32, 4) }, uv.Kind.KemSecretKey)), 'AUTH');
  const cheap = { memoryKiB: 19 * 1024, passes: 2, parallelism: 1 };
  const pblob = uv.protectSecretKey(k, { passphrase: 'correct horse', argon2: cheap });
  assert.deepEqual(uv.unprotectSecretKey(pblob, { passphrase: 'correct horse' }, uv.Kind.KemSecretKey).key.key, k.key);
  assert.equal(code(() => uv.unprotectSecretKey(pblob, { passphrase: 'wrong' }, uv.Kind.KemSecretKey)), 'AUTH');
  const weak = Buffer.from(pblob);
  weak.writeUInt32BE(1024, 9); // memoryKiB lowered by an attacker
  assert.equal(code(() => uv.unprotectSecretKey(weak, { passphrase: 'correct horse' }, uv.Kind.KemSecretKey)), 'POLICY');
});
