// Signed suite revocation (tools/suite-revocation.ts, AI Threat Defense R5). Throwaway keys only. SLH-DSA-256s
// signing is slow, so only four root signatures are made; negative cases edit the signature lists.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';
import { BundleType, ROOTSET_CONTEXT, encodeBundle, encodeRootSet, generateRole } from '../tools/release-sign.ts';
import {
  RevocationError, applyRevocation, encodeRevocation, parseRevocation, signRevocation, verifyRevocation, verifyRevocationChain,
} from '../tools/suite-revocation.ts';

const [rootA, rootB, rootC, rootD] = [generateRole('root'), generateRole('root'), generateRole('root'), generateRole('root')];
const set1 = encodeRootSet({ version: 1, k: 2, roots: [rootA.publicKey, rootB.publicKey, rootC.publicKey] });
const t0 = 1_800_000_000_000;

const rev1 = encodeRevocation({ rootSetVersion: 1, sequence: 1, issuedAtMs: t0, reason: 'drill', kem: [], sig: [uv.SigSuite.MLDSA65_ED25519], aead: [] });
const rev2 = encodeRevocation({ rootSetVersion: 1, sequence: 2, issuedAtMs: t0 + 1, reason: 'drill', kem: [uv.KemSuite.XWING], sig: [uv.SigSuite.MLDSA65_ED25519], aead: [] });
const s1 = [signRevocation(rootA, rev1), signRevocation(rootB, rev1)];
const s2 = [signRevocation(rootB, rev2), signRevocation(rootC, rev2)];
const outsider = signRevocation(rootD, rev1);

test('k distinct roots: accepted; the revoked suite is then refused with POLICY, others still verify', () => {
  const r = verifyRevocation(set1, rev1, s1, { sequence: 0 });
  const policy = applyRevocation(uv.DEFAULT_POLICY, r);
  assert.ok(!policy.sig.includes(uv.SigSuite.MLDSA65_ED25519));
  const k65 = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const k87 = uv.generateSigKey(uv.SigSuite.MLDSA87_ED25519);
  const m = Buffer.from('drill');
  const sig65 = uv.sign(k65, 'drill', m);
  assert.equal(uv.verify(k65.publicKey, 'drill', m, sig65, uv.DEFAULT_POLICY), true);
  assert.throws(() => uv.verify(k65.publicKey, 'drill', m, sig65, policy), /POLICY/);
  assert.equal(uv.verify(k87.publicKey, 'drill', m, uv.sign(k87, 'drill', m), policy), true);
});

test('quorum: one root, a duplicated root or an outsider root is not enough', () => {
  assert.throws(() => verifyRevocation(set1, rev1, [s1[0]], { sequence: 0 }), /quorum: 1 of required 2/);
  assert.throws(() => verifyRevocation(set1, rev1, [s1[0], s1[0]], { sequence: 0 }), /quorum: 1 of/);
  assert.throws(() => verifyRevocation(set1, rev1, [s1[0], outsider], { sequence: 0 }), /quorum: 1 of/);
  assert.throws(() => verifyRevocation(set1, rev2, s1, { sequence: 0 }), /quorum: 0 of/); // signatures over another statement
});

test('anti-rollback, equivocation, idempotent replay, no silent un-revoke', () => {
  const r1 = verifyRevocation(set1, rev1, s1, { sequence: 0 });
  const r2 = verifyRevocation(set1, rev2, s2, { sequence: 1, statement: rev1 });
  assert.deepEqual(applyRevocation(uv.DEFAULT_POLICY, r2).kem, [uv.KemSuite.MLKEM1024_P384]);
  assert.throws(() => verifyRevocation(set1, rev1, s1, { sequence: 2, statement: rev2 }), /rollback/);
  assert.throws(() => verifyRevocation(set1, rev1, s1, { sequence: 1, statement: rev2 }), /equivocation/);
  assert.equal(verifyRevocation(set1, rev1, s1, { sequence: 1, statement: rev1 }).sequence, 1);
  const rev3 = encodeRevocation({ rootSetVersion: 1, sequence: 3, issuedAtMs: t0 + 2, reason: 'drill', kem: [], sig: [uv.SigSuite.MLDSA65_ED25519], aead: [] });
  assert.throws(() => verifyRevocation(set1, rev3, [], { sequence: 2, statement: rev2 }), /un-revoke of kem suite 1/);
  assert.throws(() => verifyRevocation(set1, rev2, s2, { sequence: 1 }), /no statement/); // R28-2: cannot skip the check
});

test('Lab R8-11: a malformed state is refused, never read as "none accepted"', () => {
  for (const bad of [{}, { sequence: NaN }, [], { sequence: -1 }, { sequence: 1.5 }, { sequence: '0' }, { sequence: 0, statement: 'x' }, null]) {
    assert.throws(() => verifyRevocation(set1, rev1, s1, bad as never), /state has an invalid|no statement/, JSON.stringify(bad));
  }
});

test('Lab R8-9: restore only under a newer root set, signed by its quorum; rotation alone restores nothing', () => {
  const set2 = encodeRootSet({ version: 2, k: 2, roots: [rootB.publicKey, rootC.publicKey, rootD.publicKey] });
  const restore = encodeRevocation({ rootSetVersion: 2, sequence: 3, issuedAtMs: t0 + 3, reason: 'restore', kem: [], sig: [], aead: [] });
  const sR = [signRevocation(rootB, restore), signRevocation(rootD, restore)];
  const r = verifyRevocation(set2, restore, sR, { sequence: 2, statement: rev2 });
  assert.deepEqual([r.kem, r.sig, r.aead], [[], [], []]);
  assert.deepEqual(applyRevocation(uv.DEFAULT_POLICY, r), uv.DEFAULT_POLICY, 'every suite is back');
  assert.equal(verifyRevocation(set2, restore, sR, { sequence: 3, statement: restore }).sequence, 3, 'idempotent replay');
  assert.throws(() => verifyRevocation(set2, restore, [signRevocation(rootA, restore), sR[0]], { sequence: 2, statement: rev2 }), /quorum: 1 of/);
  const same = encodeRevocation({ rootSetVersion: 1, sequence: 3, issuedAtMs: t0 + 3, reason: 'restore', kem: [], sig: [], aead: [] });
  assert.throws(() => verifyRevocation(set1, same, [], { sequence: 2, statement: rev2 }), /restore needs a newer root set than 1/);
  const drop = encodeRevocation({ rootSetVersion: 2, sequence: 3, issuedAtMs: t0 + 3, reason: 'drill', kem: [], sig: [uv.SigSuite.MLDSA65_ED25519], aead: [] });
  assert.throws(() => verifyRevocation(set2, drop, [], { sequence: 2, statement: rev2 }), /un-revoke of kem suite 1 needs a restore statement/);
});

test('Lab R8-13: a fresh install learns the current state from the latest statement; baseline may list none', () => {
  const set2 = encodeRootSet({ version: 2, k: 2, roots: [rootB.publicKey, rootC.publicKey, rootD.publicKey] });
  // After a restore that keeps 0x0101 revoked, a fresh install (nothing accepted) accepts that restore as its state.
  const keep = encodeRevocation({ rootSetVersion: 2, sequence: 3, issuedAtMs: t0 + 3, reason: 'restore', kem: [], sig: [uv.SigSuite.MLDSA65_ED25519], aead: [] });
  const r = verifyRevocation(set2, keep, [signRevocation(rootC, keep), signRevocation(rootD, keep)], { sequence: 0 });
  assert.deepEqual(applyRevocation(uv.DEFAULT_POLICY, r).sig.includes(uv.SigSuite.MLDSA65_ED25519), false, 'still revoked on the fresh install');
  const base = encodeRevocation({ rootSetVersion: 1, sequence: 1, issuedAtMs: t0, reason: 'baseline', kem: [], sig: [], aead: [] });
  assert.equal(verifyRevocation(set1, base, [signRevocation(rootA, base), signRevocation(rootB, base)], { sequence: 0 }).reason, 'baseline');
  assert.throws(() => encodeRevocation({ rootSetVersion: 1, sequence: 1, issuedAtMs: t0, reason: 'drill', kem: [], sig: [], aead: [] }), /at least one suite/);
  const baseDrop = encodeRevocation({ rootSetVersion: 1, sequence: 3, issuedAtMs: t0 + 3, reason: 'baseline', kem: [], sig: [], aead: [] });
  assert.throws(() => verifyRevocation(set1, baseDrop, [], { sequence: 2, statement: rev2 }), /un-revoke of kem suite 1/);
});

test('Lab R8-14: a newer root set is reached only through signed root-set updates; a forged set is refused', () => {
  const set2 = encodeRootSet({ version: 2, k: 2, roots: [rootB.publicKey, rootC.publicKey, rootD.publicKey] });
  const upd = (set: Buffer, signers: uv.SecretKey[]) => encodeBundle({ type: BundleType.RootSet, statement: set, pop: Buffer.alloc(0), signatures: signers.map((k) => uv.sign(k, ROOTSET_CONTEXT, set)) });
  const restore = encodeRevocation({ rootSetVersion: 2, sequence: 3, issuedAtMs: t0 + 3, reason: 'restore', kem: [], sig: [], aead: [] });
  const sR = [signRevocation(rootB, restore), signRevocation(rootD, restore)];
  assert.equal(verifyRevocationChain(set1, [upd(set2, [rootA, rootB])], restore, sR, { sequence: 2, statement: rev2 }).reason, 'restore');
  assert.throws(() => verifyRevocationChain(set1, [upd(set2, [rootA])], restore, sR, { sequence: 2, statement: rev2 }), /root quorum not met for root set 2/);
  const forged = encodeRootSet({ version: 2, k: 1, roots: [rootD.publicKey] });
  const sF = [signRevocation(rootD, restore)];
  assert.throws(() => verifyRevocationChain(set1, [upd(forged, [rootD])], restore, sF, { sequence: 2, statement: rev2 }), /root quorum not met for root set 2/);
  assert.throws(() => verifyRevocationChain(set1, [], restore, sR, { sequence: 2, statement: rev2 }), /statement is for root set 2, pinned is 1/);
});

test('strict statement: canonical bytes, known suites only, pinned root-set version', () => {
  assert.throws(() => parseRevocation(Buffer.from(rev1.toString().replace('"drill"', '"drill" '))), RevocationError);
  assert.throws(() => encodeRevocation({ rootSetVersion: 1, sequence: 1, issuedAtMs: t0, reason: 'drill', kem: [0x7777], sig: [], aead: [] }), /unknown kem suite/);
  assert.throws(() => encodeRevocation({ rootSetVersion: 1, sequence: 1, issuedAtMs: t0, reason: 'drill', kem: [], sig: [], aead: [] }), /at least one suite/);
  const set2 = encodeRootSet({ version: 2, k: 2, roots: [rootA.publicKey, rootB.publicKey, rootC.publicKey] });
  assert.throws(() => verifyRevocation(set2, rev1, s1, { sequence: 0 }), /root set 1, pinned is 2/);
});

test('revoking every suite of a kind leaves an empty list: everything of that kind is refused (fail closed)', () => {
  const p = applyRevocation(uv.CAT5_POLICY, { rootSetVersion: 1, sequence: 1, issuedAtMs: t0, reason: 'drill', kem: [uv.KemSuite.MLKEM1024_P384], sig: [], aead: [] });
  assert.deepEqual(p.kem, []);
});
