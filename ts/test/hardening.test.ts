// Regression tests for the 2026-12-07 attack-lab findings (research lane F).
// Each test names the finding it pins down.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as nc from 'node:crypto';
import * as uv from '../src/index.ts';
import { Writer, utf8 } from '../src/encoding.ts';
import { aesGcmSeal, hkdf, sha3_256 } from '../src/primitives.ts';
import { xwingEncapsulate } from '../src/kem.ts';

const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code;
  }
  return 'NO_ERROR';
};

// Build a stanza the way an attacker with write access (but no secret key) can: wrap any DEK for the victim's kid.
const coreLenOf = (env: Buffer) => 8 + 3 + env[10] + 32 + (env[4] === 2 ? 32 : 0); // v2: + commitment
function injectedStanza(env: Buffer, r: uv.PublicKey, dek: Buffer, lowOrder = false): Buffer {
  const h = sha3_256(env.subarray(0, coreLenOf(env)));
  const { sharedSecret, ciphertext } = xwingEncapsulate(r.key);
  const aad = new Writer().raw(h).u16(r.suite).raw(r.kid).done();
  const kek = hkdf(sharedSecret, h, Buffer.concat([utf8(`UVPQ-v${env[4]}-WRAP\0`), aad.subarray(32)]), 32);
  const ct = lowOrder ? Buffer.concat([ciphertext.subarray(0, ciphertext.length - 32), Buffer.alloc(32)]) : ciphertext;
  return new Writer().u16(r.suite).raw(r.kid).bytes(ct).bytes(aesGcmSeal(kek, Buffer.alloc(12), aad, dek)).done();
}
function prependStanza(env: Buffer, st: Buffer): Buffer {
  const coreLen = coreLenOf(env);
  const n = env.readUInt16BE(coreLen);
  const cnt = Buffer.alloc(2);
  cnt.writeUInt16BE(n + 1);
  return Buffer.concat([env.subarray(0, coreLen), cnt, st, env.subarray(coreLen + 2)]);
}

test('F-02: an injected stanza for our kid is skipped; open and rewrap use the DEK that authenticates the payload (v1 and v2)', () => {
  const ctx = 'uv-backup/archive';
  for (const version of [1, 2] as const) {
    const oldKey = uv.generateKemKey();
    const newKey = uv.generateKemKey();
    const env = uv.seal(Buffer.from('precious backup'), { context: ctx, recipients: [oldKey.publicKey], version });
    assert.equal(env[4], version);
    for (const lowOrder of [false, true]) {
      const t = prependStanza(env, injectedStanza(env, oldKey.publicKey, nc.randomBytes(32), lowOrder));
      assert.equal(uv.open(t, { context: ctx, keys: [oldKey], allowV1: true }).plaintext.toString(), 'precious backup');
      const moved = uv.rewrap(t, { using: [oldKey], add: [newKey.publicKey], remove: [oldKey.publicKey.kid] });
      assert.equal(uv.open(moved, { context: ctx, keys: [newKey], allowV1: true }).plaintext.toString(), 'precious backup');
    }
    // Only a junk stanza for our kid (the genuine one removed): refused, never a wrong plaintext.
    const other = uv.generateKemKey();
    const env2 = uv.seal(Buffer.from('x'), { context: ctx, recipients: [other.publicKey], version });
    const junk = prependStanza(env2, injectedStanza(env2, oldKey.publicKey, nc.randomBytes(32)));
    assert.equal(code(() => uv.open(junk, { context: ctx, keys: [oldKey], allowV1: true })), 'AUTH');
    assert.equal(code(() => uv.rewrap(junk, { using: [oldKey], add: [newKey.publicKey] })), 'AUTH');
  }
});

test('pre-audit 2026-12-29: a stanza injected under the NEW kid cannot make rewrap skip the new recipient (v1 and v2)', () => {
  const ctx = 'uv-backup/archive';
  for (const version of [1, 2] as const) {
    const oldKey = uv.generateKemKey(), newKey = uv.generateKemKey();
    const env = uv.seal(Buffer.from('precious backup'), { context: ctx, recipients: [oldKey.publicKey], version });
    const t = prependStanza(env, injectedStanza(env, newKey.publicKey, nc.randomBytes(32)));
    const moved = uv.rewrap(t, { using: [oldKey], add: [newKey.publicKey, newKey.publicKey], remove: [oldKey.publicKey.kid] });
    assert.equal(uv.open(moved, { context: ctx, keys: [newKey], allowV1: true }).plaintext.toString(), 'precious backup');
  }
});

test('pre-audit 2026-12-29 (C-F4): decapsulations per open are capped at MAX_DECAP_ATTEMPTS', () => {
  const ctx = 'uv-backup/archive';
  const k = uv.generateKemKey();
  const env = uv.seal(Buffer.from('x'), { context: ctx, recipients: [k.publicKey] });
  const pad = (n: number) => {
    let t = env;
    for (let i = 0; i < n; i++) t = prependStanza(t, injectedStanza(env, k.publicKey, nc.randomBytes(32)));
    return t;
  };
  // 7 injected + the genuine stanza = 8 attempts: still opens
  assert.equal(uv.open(pad(uv.MAX_DECAP_ATTEMPTS - 1), { context: ctx, keys: [k] }).plaintext.toString(), 'x');
  // one more and the genuine stanza is never reached
  assert.equal(code(() => uv.open(pad(uv.MAX_DECAP_ATTEMPTS), { context: ctx, keys: [k] })), 'AUTH');
});

test('F-04a: naming signers makes a signature required (opt out with requireSignature: false)', () => {
  const alice = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const bob = uv.generateKemKey();
  const forged = uv.seal(Buffer.from('pay Mallory'), { context: 'uv-mail/body', recipients: [bob.publicKey] });
  assert.equal(code(() => uv.open(forged, { context: 'uv-mail/body', keys: [bob], signers: [alice.publicKey] })), 'UNSIGNED');
  assert.equal(uv.open(forged, { context: 'uv-mail/body', keys: [bob], signers: [alice.publicKey], requireSignature: false }).signer, undefined);
  const real = uv.seal(Buffer.from('hi'), { context: 'uv-mail/body', recipients: [bob.publicKey], signer: alice });
  assert.ok(uv.open(real, { context: 'uv-mail/body', keys: [bob], signers: [alice.publicKey] }).signer?.kid.equals(alice.publicKey.kid));
});

test('F-04c: envelope contexts are capped at 245 bytes for signed and unsigned seals alike', () => {
  const k = uv.generateKemKey();
  const s = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const ok = 'a'.repeat(245);
  assert.equal(uv.open(uv.seal(Buffer.from('x'), { context: ok, recipients: [k.publicKey], signer: s }), { context: ok, keys: [k], signers: [s.publicKey] }).plaintext.toString(), 'x');
  assert.equal(code(() => uv.seal(Buffer.from('x'), { context: 'a'.repeat(246), recipients: [k.publicKey] })), 'ENCODE');
});

test('F-05: contexts compare as bytes; ill-formed strings and invalid UTF-8 are refused', () => {
  const s = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  assert.equal(code(() => uv.sign(s, 'a\uD800', Buffer.from('m'))), 'ENCODE');
  const sig = uv.sign(s, 'ctx�', Buffer.from('m'));
  assert.equal(uv.verify(s.publicKey, 'ctx�', Buffer.from('m'), sig), true);
  assert.equal(code(() => uv.verify(s.publicKey, 'ctx\uD800', Buffer.from('m'), sig)), 'ENCODE');
  // Replace the stored EF BF BD (U+FFFD) by a lone FF byte: not valid UTF-8 -> decode error, not a match.
  const i = sig.indexOf(Buffer.from([0xef, 0xbf, 0xbd]));
  const mal = Buffer.concat([sig.subarray(0, i - 4), Buffer.from([4]), sig.subarray(i - 3, i), Buffer.from([0xff]), sig.subarray(i + 3)]);
  assert.equal(code(() => uv.verify(s.publicKey, 'ctx�', Buffer.from('m'), mal)), 'DECODE');
});

test('F-06/F-09: Argon2id parameters are range-checked on protect; KEK length on unprotect', () => {
  const k = uv.generateKemKey();
  assert.equal(code(() => uv.protectSecretKey(k, { passphrase: 'pw', argon2: { memoryKiB: 8, passes: 1, parallelism: 1 } })), 'POLICY');
  assert.equal(code(() => uv.protectSecretKey(k, { passphrase: 'pw', argon2: { memoryKiB: 2 * 1024 * 1024, passes: 3, parallelism: 1 } })), 'POLICY');
  assert.equal(code(() => uv.protectSecretKey(k, { passphrase: 'pw', argon2: { memoryKiB: 64 * 1024, passes: 11, parallelism: 1 } })), 'POLICY');
  const blob = uv.protectSecretKey(k, { kek: Buffer.alloc(32, 7) });
  assert.equal(code(() => uv.unprotectSecretKey(blob, { kek: Buffer.alloc(16, 7) }, uv.Kind.KemSecretKey)), 'KEY');
});

test('F-07/F-08: rotation statements are validated and library contexts are reserved', () => {
  const auth = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const a = uv.generateKemKey();
  const b = uv.generateKemKey();
  assert.equal(code(() => uv.issueRotation({ authority: auth, oldKey: a.publicKey, newKey: b.publicKey, issuedAtMs: 10n, oldKeyNotAfterMs: 5n, reason: 1 })), 'ENCODE');
  const stmt = uv.issueRotation({ authority: auth, oldKey: a.publicKey, newKey: b.publicKey, issuedAtMs: 10n, oldKeyNotAfterMs: 20n, reason: 1 });
  assert.ok(uv.verifyRotation(stmt, auth.publicKey).newKey.kid.equals(b.publicKey.kid));
  // Rewrite the unsigned header suite: refused.
  const t = Buffer.from(stmt);
  t.writeUInt16BE(uv.SigSuite.MLDSA87_ED25519, 6);
  assert.equal(code(() => uv.verifyRotation(t, auth.publicKey)), 'DECODE');
  // A generic signing oracle can no longer mint rotation or seal signatures.
  assert.equal(code(() => uv.sign(auth, 'uvpq-rotation', Buffer.from('x'))), 'CONTEXT');
  assert.equal(code(() => uv.sign(auth, 'uvpq-seal/uv-mail/body', Buffer.from('x'))), 'CONTEXT');
  assert.equal(code(() => uv.verify(auth.publicKey, 'uvpq-rotation', Buffer.from('x'), stmt)), 'CONTEXT');
});

test('F-10: SLH-DSA secret key import recomputes PK.root and refuses a mismatch (0x0103, 0x0104)', () => {
  for (const suite of [uv.SigSuite.SLHDSA128S_ED25519, uv.SigSuite.SLHDSA256S_ED25519]) {
    const k = uv.generateSigKey(suite);
    const enc = uv.encodeSecretKey(k);
    // Intact key round-trips to the same public key.
    assert.ok(uv.decodeSecretKey(enc, uv.Kind.SigSecretKey).publicKey.kid.equals(k.publicKey.kid));
    // Encoding ends with pqSecret (SK.seed || SK.prf || PK.seed || PK.root) || ed25519 seed(32).
    const bad = Buffer.from(enc);
    bad[bad.length - 33] ^= 0x01; // last byte of PK.root
    assert.equal(code(() => uv.decodeSecretKey(bad, uv.Kind.SigSecretKey)), 'KEY');
    // Same through the protected-key path.
    const kek = { kek: Buffer.alloc(32, 9) };
    const blob = uv.protectSecretKey({ ...k, key: bad.subarray(bad.length - k.key.length) }, kek);
    assert.equal(code(() => uv.unprotectSecretKey(blob, kek, uv.Kind.SigSecretKey)), 'KEY');
  }
});

// Research round 2026-12-08 (R-01): verify-after-sign fault countermeasure (SPEC §5.2.1).
// A secret key whose stored public key no longer matches (corruption, fault in memory) must
// produce an error, never a released signature.
test('R-01 verify-after-sign: a signer whose secret no longer matches its public key is refused', () => {
  for (const suite of [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.MLDSA87_ED25519]) {
    const sk = uv.generateSigKey(suite);
    assert.ok(uv.verify(sk.publicKey, 'r01', Buffer.from('m'), uv.sign(sk, 'r01', Buffer.from('m'))));
    const bad = { ...sk, key: Buffer.from(sk.key) };
    bad.key[0] ^= 1; // flip one bit of the ML-DSA seed: signs validly, but for another key
    assert.equal(code(() => uv.sign(bad, 'r01', Buffer.from('m'))), 'BACKEND');
    const badEd = { ...sk, key: Buffer.from(sk.key) };
    badEd.key[badEd.key.length - 1] ^= 1; // flip the Ed25519 seed
    assert.equal(code(() => uv.sign(badEd, 'r01', Buffer.from('m'))), 'BACKEND');
  }
});
