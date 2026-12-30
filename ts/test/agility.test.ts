// Crypto-agility runbook (CRYPTO_AGILITY_RUNBOOK.md), executed step by step: a store of envelopes and signatures
// moves from the INTERACTIVE profile (X-Wing 0x0001, ML-DSA-65+Ed25519 0x0101) to LONG_LIVED (0x0002 / 0x0102),
// then to PURE_PQ (0x0003 / 0x0105), with signed rotation statements, a keyring, rewrap without re-encrypting
// payloads, retirement, policy narrowing, a compromise rotation and the refusals that must hold throughout.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  CAT5_POLICY, CNSA2_POLICY, DEFAULT_POLICY, Keyring, Kind, KemSuite, Profile, RotationReason, SigSuite, UvPqError,
  generateKemKeyForProfile, generateSigKey, generateSigKeyForProfile, issueRotation, issueRotationSequenced, newRotationState, open, profileSuites, recipients, rewrap, seal,
  sign, verify, verifyRotation, verifyRotationOrdered,
} from '../src/index.ts';
import type { Policy, SecretKey } from '../src/index.ts';

const ALL: Policy = { kem: [KemSuite.XWING, KemSuite.MLKEM1024_P384, KemSuite.MLKEM1024], sig: [...DEFAULT_POLICY.sig, SigSuite.MLDSA87], aead: DEFAULT_POLICY.aead };
const code = (c: string) => (e: unknown) => e instanceof UvPqError && e.code === c;
const T0 = 1_765_000_000_000n;

test('runbook: profile switch INTERACTIVE -> LONG_LIVED -> PURE_PQ with rotation, rewrap and retirement', () => {
  // Step 0: the authority (identity root) that signs rotation statements, a long-lived SLH-DSA root.
  const authority = generateSigKeyForProfile(Profile.LONG_LIVED, { root: true });
  assert.equal(authority.suite, SigSuite.SLHDSA256S_ED25519);

  // Existing state: data sealed to the INTERACTIVE KEM key, documents signed with the INTERACTIVE signing key.
  const k1 = generateKemKeyForProfile(Profile.INTERACTIVE);
  const s1 = generateSigKeyForProfile(Profile.INTERACTIVE);
  assert.equal(k1.suite, profileSuites(Profile.INTERACTIVE).kem);
  const ring = new Keyring();
  ring.add(k1);
  const store = Array.from({ length: 5 }, (_, i) => seal(Buffer.from(`record ${i}`), { context: 'uv-agility/store', recipients: [ring.active(Kind.KemSecretKey).publicKey] }));
  const oldSig = sign(s1, 'uv-agility/doc', Buffer.from('contract'));

  // Step 1: generate the new profile's keys and publish signed rotation statements (reason SuiteMigration).
  const k2 = generateKemKeyForProfile(Profile.LONG_LIVED);
  const s2 = generateSigKeyForProfile(Profile.LONG_LIVED);
  assert.equal(k2.suite, KemSuite.MLKEM1024_P384);
  assert.equal(s2.suite, SigSuite.MLDSA87_ED25519);
  // Sequenced statements (kind 0x31), one key line each, so relying parties can refuse a replayed older statement
  // (Lab R8-2: the runbook uses the ordered check, not the replayable kind-0x30 path).
  const rotK = issueRotationSequenced({ authority, oldKey: k1.publicKey, newKey: k2.publicKey, issuedAtMs: T0, oldKeyNotAfterMs: T0 + 86_400_000n, reason: RotationReason.SuiteMigration, sequence: 1n });
  const rotS = issueRotationSequenced({ authority, oldKey: s1.publicKey, newKey: s2.publicKey, newSecret: s2, issuedAtMs: T0, oldKeyNotAfterMs: T0 + 86_400_000n, reason: RotationReason.SuiteMigration, sequence: 1n });
  // Every relying party verifies the statement against the pinned authority and its stored state, then stores the
  // returned state before trusting the new key.
  const vK = verifyRotationOrdered(rotK, authority.publicKey, newRotationState(authority.publicKey.kid, k1.publicKey.kid));
  assert.ok(vK.rotation.newKey.kid.equals(k2.publicKey.kid));
  assert.equal(vK.rotation.reason, RotationReason.SuiteMigration);
  assert.equal(vK.rotation.antiRollback, true);
  let stateK = vK.state;
  assert.ok(verifyRotationOrdered(rotS, authority.publicKey, newRotationState(authority.publicKey.kid, s1.publicKey.kid)).rotation.newKey.kid.equals(s2.publicKey.kid));
  // A statement signed by anyone else, or altered, is refused.
  const mallory = generateSigKey(SigSuite.MLDSA65_ED25519);
  assert.throws(() => verifyRotation(rotK, mallory.publicKey));
  const bent = Buffer.from(rotK); bent[bent.length - 1] ^= 1;
  assert.throws(() => verifyRotationOrdered(bent, authority.publicKey, newRotationState(authority.publicKey.kid, k1.publicKey.kid)));
  // The legacy unsequenced form is refused on the ordered path (downgrade).
  const legacy = issueRotation({ authority, oldKey: k1.publicKey, newKey: k2.publicKey, issuedAtMs: T0, oldKeyNotAfterMs: T0 + 86_400_000n, reason: RotationReason.SuiteMigration });
  assert.throws(() => verifyRotationOrdered(legacy, authority.publicKey, newRotationState(authority.publicKey.kid, k1.publicKey.kid)), /downgrade:/);
  // A signing-key rotation without proof of possession by the new key is refused at issue time.
  assert.throws(() => issueRotation({ authority, oldKey: s1.publicKey, newKey: s2.publicKey, issuedAtMs: T0, oldKeyNotAfterMs: T0, reason: RotationReason.SuiteMigration }), code('KEY'));

  // Step 2: the new key becomes active; the old one is decrypt-only. New data goes to the new key only.
  ring.add(k2);
  assert.ok(ring.active(Kind.KemSecretKey).publicKey.kid.equals(k2.publicKey.kid));
  assert.equal(ring.usable(Kind.KemSecretKey).length, 2);
  assert.throws(() => ring.retire(k2.publicKey.kid), code('KEY')); // the active key cannot be retired
  const fresh = seal(Buffer.from('new record'), { context: 'uv-agility/store', recipients: [ring.active(Kind.KemSecretKey).publicKey] });
  assert.deepEqual(recipients(fresh).map((r) => r.kemSuite), [KemSuite.MLKEM1024_P384]);

  // Step 3: rewrap every stored object to the new key and drop the old stanza (payload not re-encrypted).
  const moved = store.map((env) => rewrap(env, { using: ring.usable(Kind.KemSecretKey), add: [k2.publicKey], remove: [k1.publicKey.kid] }));
  moved.forEach((env, i) => {
    assert.equal(open(env, { context: 'uv-agility/store', keys: [k2] }).plaintext.toString(), `record ${i}`);
    assert.deepEqual(recipients(env).map((r) => r.kemSuite), [KemSuite.MLKEM1024_P384]);
    assert.throws(() => open(env, { context: 'uv-agility/store', keys: [k1] }), code('NO_KEY'));
  });

  // Step 4: retire the old key once nothing needs it. Retired keys are not offered for opening.
  ring.retire(k1.publicKey.kid);
  assert.deepEqual(ring.usable(Kind.KemSecretKey).map((k) => k.publicKey.kid.toString('hex')), [k2.publicKey.kid.toString('hex')]);
  assert.equal(ring.states().find((s) => s.kid === k1.publicKey.kid.toString('hex'))?.state, 'retired');

  // Step 5: narrow the verifier policy. Under CAT5_POLICY the INTERACTIVE suites are refused, the new ones accepted.
  const newSig = sign(s2, 'uv-agility/doc', Buffer.from('contract'));
  assert.equal(verify(s2.publicKey, 'uv-agility/doc', Buffer.from('contract'), newSig, CAT5_POLICY), true);
  assert.throws(() => verify(s1.publicKey, 'uv-agility/doc', Buffer.from('contract'), oldSig, CAT5_POLICY), code('POLICY'));
  assert.equal(open(moved[0]!, { context: 'uv-agility/store', keys: [k2], policy: CAT5_POLICY }).plaintext.toString(), 'record 0');
  assert.throws(() => open(store[0]!, { context: 'uv-agility/store', keys: [k1], policy: CAT5_POLICY }), code('POLICY'));
  // Old signatures stay verifiable under the policy that allowed them (archives), never under the narrowed one.
  assert.equal(verify(s1.publicKey, 'uv-agility/doc', Buffer.from('contract'), oldSig), true);

  // Step 6: switch to PURE_PQ (opt-in, CNSA 2.0 end state) the same way.
  const k3 = generateKemKeyForProfile(Profile.PURE_PQ);
  const s3 = generateSigKeyForProfile(Profile.PURE_PQ);
  assert.equal(k3.suite, KemSuite.MLKEM1024);
  assert.equal(s3.suite, SigSuite.MLDSA87);
  const rot3 = issueRotationSequenced({ authority, oldKey: k2.publicKey, newKey: k3.publicKey, issuedAtMs: T0 + 1n, oldKeyNotAfterMs: T0 + 2n, reason: RotationReason.SuiteMigration, sequence: 2n });
  const v3 = verifyRotationOrdered(rot3, authority.publicKey, stateK, ALL);
  assert.ok(v3.rotation.newKey.kid.equals(k3.publicKey.kid));
  stateK = v3.state;
  // Replaying step 1's statement now is a rollback, so k2 cannot be made current again.
  assert.throws(() => verifyRotationOrdered(rotK, authority.publicKey, stateK, ALL), /rollback:/);
  ring.add(k3);
  const pure = moved.map((env) => rewrap(env, { using: ring.usable(Kind.KemSecretKey), add: [k3.publicKey], remove: [k2.publicKey.kid], policy: ALL }));
  assert.equal(open(pure[4]!, { context: 'uv-agility/store', keys: [k3], policy: CNSA2_POLICY }).plaintext.toString(), 'record 4');
  assert.throws(() => open(moved[4]!, { context: 'uv-agility/store', keys: [k2], policy: CNSA2_POLICY }), code('POLICY'));
  const pureSig = sign(s3, 'uv-agility/doc', Buffer.from('contract'));
  assert.equal(verify(s3.publicKey, 'uv-agility/doc', Buffer.from('contract'), pureSig, CNSA2_POLICY), true);
  assert.throws(() => verify(s2.publicKey, 'uv-agility/doc', Buffer.from('contract'), newSig, CNSA2_POLICY), code('POLICY'));
  // The default (hybrid) policy does not silently accept pure objects: the switch is explicit on both sides.
  assert.throws(() => verify(s3.publicKey, 'uv-agility/doc', Buffer.from('contract'), pureSig), code('POLICY'));
});

test('runbook: compromise rotation ends the old key at once', () => {
  const authority = generateSigKeyForProfile(Profile.LONG_LIVED, { root: true });
  const old = generateSigKeyForProfile(Profile.INTERACTIVE);
  const next = generateSigKeyForProfile(Profile.INTERACTIVE);
  const stmt = issueRotationSequenced({ authority, oldKey: old.publicKey, newKey: next.publicKey, newSecret: next, issuedAtMs: T0, oldKeyNotAfterMs: T0, reason: RotationReason.Compromise, sequence: 1n });
  const r = verifyRotationOrdered(stmt, authority.publicKey, newRotationState(authority.publicKey.kid, old.publicKey.kid)).rotation;
  assert.equal(r.reason, RotationReason.Compromise);
  assert.equal(r.oldKeyNotAfterMs, r.issuedAtMs); // no overlap window: anything the old key signs from now on is suspect
  // The application's acceptance rule (runbook step C3): a signature by the old key is accepted only for objects
  // whose trusted timestamp is before oldKeyNotAfterMs.
  const accept = (signedAtMs: bigint, key: SecretKey) => !key.publicKey.kid.equals(r.oldKey.kid) || signedAtMs < r.oldKeyNotAfterMs;
  assert.equal(accept(T0 - 1n, old), true);
  assert.equal(accept(T0, old), false);
  assert.equal(accept(T0 + 10n, next), true);
  assert.throws(() => issueRotation({ authority, oldKey: old.publicKey, newKey: next.publicKey, newSecret: next, issuedAtMs: T0, oldKeyNotAfterMs: T0 - 1n, reason: RotationReason.Compromise }), code('ENCODE'));
});
