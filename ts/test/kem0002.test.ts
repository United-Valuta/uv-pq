// KEM suite 0x0002 = MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3) and profiles.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { p384PublicFromSeed } from '../src/kem.ts';

const hex = (s: string) => Buffer.from(s, 'hex');
const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code;
  }
  return 'NO_ERROR';
};
const V = JSON.parse(readFileSync(new URL('../../vectors/mlkem1024-p384-draft04-vectors.json', import.meta.url), 'utf8'));

test('MLKEM1024-P384 draft-04 Appendix B.3: keygen, ct_T and decapsulation byte-exact (all vectors)', () => {
  assert.equal(V.vectors.length, 10);
  for (const [i, v] of V.vectors.entries()) {
    const kp = uv.mlkem1024p384KeyPairDerand(hex(v.seed));
    assert.equal(kp.publicKey.length, 1665);
    assert.equal(kp.publicKey.toString('hex'), v.encapsulation_key, `ek #${i}`);
    assert.equal(hex(v.decapsulation_key).toString('hex'), v.seed, `dk is the seed #${i}`);
    // OpenSSL's ML-KEM has no derandomized Encaps, so the TS side checks the P-384 half of the
    // ciphertext from the vector randomness and the full shared secret via Decaps. The Rust core
    // checks EncapsDerand end to end.
    const ct = hex(v.ciphertext);
    assert.equal(ct.length, 1665);
    assert.equal(p384PublicFromSeed(hex(v.randomness).subarray(32)).toString('hex'), ct.subarray(1568).toString('hex'), `ct_T #${i}`);
    assert.equal(uv.mlkem1024p384Decapsulate(ct, hex(v.seed)).toString('hex'), v.shared_secret, `ss #${i}`);
  }
});

test('MLKEM1024-P384: sizes, roundtrip, implicit rejection, explicit rejection of bad points', () => {
  assert.deepEqual([uv.MLKEM1024_P384.secretKeyBytes, uv.MLKEM1024_P384.publicKeyBytes, uv.MLKEM1024_P384.ciphertextBytes, uv.MLKEM1024_P384.sharedSecretBytes], [32, 1665, 1665, 32]);
  const kp = uv.mlkem1024p384Generate();
  const { sharedSecret, ciphertext } = uv.mlkem1024p384Encapsulate(kp.publicKey);
  assert.equal(ciphertext.length, 1665);
  assert.deepEqual(uv.mlkem1024p384Decapsulate(ciphertext, kp.secretKey), sharedSecret);
  const bad = Buffer.from(ciphertext);
  bad[10] ^= 1; // ML-KEM part: implicit rejection, different secret, no error
  assert.notDeepEqual(uv.mlkem1024p384Decapsulate(bad, kp.secretKey), sharedSecret);
  const offCurve = Buffer.from(ciphertext);
  offCurve[1665 - 1] ^= 1; // P-384 point no longer on the curve
  assert.equal(code(() => uv.mlkem1024p384Decapsulate(offCurve, kp.secretKey)), 'KEM');
  const hybridForm = Buffer.from(ciphertext);
  hybridForm[1568] = 0x06; // SEC1 "hybrid" encoding is not the uncompressed form the draft requires
  assert.equal(code(() => uv.mlkem1024p384Decapsulate(hybridForm, kp.secretKey)), 'KEM');
  assert.equal(code(() => uv.mlkem1024p384Decapsulate(ciphertext.subarray(1), kp.secretKey)), 'KEM');
  const badPk = Buffer.from(kp.publicKey);
  badPk[1665 - 1] ^= 1;
  assert.equal(code(() => uv.mlkem1024p384Encapsulate(badPk)), 'KEY');
  // A seed whose P-384 half is >= n (here: all-0xff) is a RandomScalar rejection.
  assert.equal(code(() => p384PublicFromSeed(Buffer.alloc(48, 0xff))), 'KEY');
  assert.equal(code(() => p384PublicFromSeed(Buffer.alloc(48, 0))), 'KEY');
});

test('suite 0x0002 keys: objects, kid, envelopes (mixed recipients), rewrap, protect, rotation', () => {
  const lk = uv.generateKemKey(uv.KemSuite.MLKEM1024_P384);
  assert.equal(lk.suite, 0x0002);
  assert.equal(lk.publicKey.key.length, 1665);
  const pubObj = uv.encodePublicKey(lk.publicKey);
  assert.deepEqual(uv.decodePublicKey(pubObj, uv.Kind.KemPublicKey).kid, lk.publicKey.kid);
  const back = uv.decodeSecretKey(uv.encodeSecretKey(lk), uv.Kind.KemSecretKey);
  assert.deepEqual(back.publicKey.key, lk.publicKey.key);
  const xk = uv.generateKemKey();
  assert.equal(xk.suite, uv.KemSuite.XWING, 'default suite unchanged');
  const data = Buffer.alloc(70000, 7);
  const env = uv.seal(data, { context: 'uv-backup/archive', recipients: [lk.publicKey, xk.publicKey] });
  assert.deepEqual(uv.recipients(env).map((r) => r.kemSuite), [0x0002, 0x0001]);
  assert.deepEqual(uv.open(env, { context: 'uv-backup/archive', keys: [lk] }).plaintext, data);
  assert.deepEqual(uv.open(env, { context: 'uv-backup/archive', keys: [xk] }).plaintext, data);
  // Policy without 0x0002 refuses the object (downgrade guard), and refuses the key.
  const onlyXwing = { kem: [uv.KemSuite.XWING], sig: [...uv.DEFAULT_POLICY.sig], aead: [...uv.DEFAULT_POLICY.aead] };
  assert.equal(code(() => uv.open(env, { context: 'uv-backup/archive', keys: [xk], policy: onlyXwing })), 'POLICY');
  assert.equal(code(() => uv.decodePublicKey(pubObj, uv.Kind.KemPublicKey, onlyXwing)), 'POLICY');
  // Rewrap: move an X-Wing-only object to a long-lived key.
  const only = uv.seal(data, { context: 'uv-cloud/object', recipients: [xk.publicKey] });
  const moved = uv.rewrap(only, { using: [xk], add: [lk.publicKey], remove: [xk.publicKey.kid] });
  assert.deepEqual(uv.open(moved, { context: 'uv-cloud/object', keys: [lk] }).plaintext, data);
  // Protected key at rest.
  const kek = Buffer.alloc(32, 3);
  const blob = uv.protectSecretKey(lk, { kek }, 'mail-store');
  assert.deepEqual(uv.unprotectSecretKey(blob, { kek }, uv.Kind.KemSecretKey).key.publicKey.kid, lk.publicKey.kid);
  // Rotation X-Wing -> MLKEM1024-P384 signed by a LONG_LIVED authority.
  const auth = uv.generateSigKeyForProfile(uv.Profile.LONG_LIVED);
  const stmt = uv.issueRotation({
    authority: auth, oldKey: xk.publicKey, newKey: lk.publicKey, issuedAtMs: 1n, oldKeyNotAfterMs: 2n, reason: uv.RotationReason.SuiteMigration,
  });
  const rot = uv.verifyRotation(stmt, auth.publicKey);
  assert.equal(rot.newKey.suite, 0x0002);
});

test('profiles: LONG_LIVED = 0x0002 + 0x0102 (roots 0x0104), INTERACTIVE = 0x0001 + 0x0101', () => {
  assert.deepEqual(uv.profileSuites(uv.Profile.LONG_LIVED), { kem: 0x0002, sig: 0x0102, rootSig: 0x0104 });
  assert.deepEqual(uv.profileSuites(uv.Profile.INTERACTIVE), { kem: 0x0001, sig: 0x0101, rootSig: 0x0101 });
  assert.equal(uv.generateKemKeyForProfile(uv.Profile.LONG_LIVED).suite, 0x0002);
  assert.equal(uv.generateKemKeyForProfile(uv.Profile.INTERACTIVE).suite, 0x0001);
  assert.equal(uv.generateSigKeyForProfile(uv.Profile.LONG_LIVED).suite, 0x0102);
  assert.equal(uv.generateSigKeyForProfile(uv.Profile.INTERACTIVE).suite, 0x0101);
  assert.equal(code(() => uv.profileSuites('quantum-proof' as uv.ProfileId)), 'SUITE');
});
