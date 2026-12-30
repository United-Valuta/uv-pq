// Lab R4-1: sequenced rotation statements (kind 0x31) with a stored RotationState. The cross-implementation vectors
// (tools/gen-rotation-vectors.ts, also checked by rust/uvpq/tests/rotation_seq.rs) must give the stated class, and a
// compromise rotation cannot be undone by replaying an older statement.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  Kind, RotationReason, SigSuite, UvPqError, decodePublicKey, generateKemKey, generateSigKey, issueRotationSequenced,
  issueRotation, newRotationState, sign, verifyRotation, verifyRotationOrdered,
} from '../src/index.ts';
import type { PublicKey, RotationState } from '../src/index.ts';

const klass = (e: unknown) => {
  if (!(e instanceof UvPqError)) throw e;
  if (e.code === 'SIGNER_UNKNOWN') return 'authority';
  if (e.code === 'BAD_SIGNATURE') return 'signature';
  if (e.code === 'KEY') { const m = /^(?:KEY: )?(state|equivocation|rollback|chain|re-activation|downgrade):/.exec(e.message); if (m) return m[1]!; }
  return 'parse';
};

test('R4-1: rotation-seq vectors give the stated class and next state', () => {
  const v = JSON.parse(readFileSync(new URL('../../vectors/uvpq-rotation-seq-vectors.json', import.meta.url), 'utf8'));
  assert.ok(v.cases.length >= 23);
  const lineAuthority = Buffer.from(v.lineAuthorityKid, 'hex');
  for (const c of v.cases) {
    const s = c.state;
    const state: RotationState = {
      authorityKid: lineAuthority, currentKid: Buffer.from(s.current, 'hex'), sequence: BigInt(s.sequence),
      ...(s.statement ? { statement: Buffer.from(s.statement, 'hex') } : {}), retired: s.retired.map((h: string) => Buffer.from(h, 'hex')),
    };
    const authority = decodePublicKey(Buffer.from(s.authority, 'hex'), Kind.SigPublicKey);
    let got: string;
    try {
      const r = verifyRotationOrdered(Buffer.from(c.statement, 'hex'), authority, state);
      got = 'accept';
      assert.equal(r.state.currentKid.toString('hex'), c.next.current, c.name);
      assert.equal(r.state.sequence.toString(), c.next.sequence, c.name);
    } catch (e) {
      if (e instanceof assert.AssertionError) throw e;
      got = klass(e);
    }
    assert.equal(got, c.expect, c.name);
  }
});

test('R4-1: compromise rotation cannot be undone; sequence 0 refused; context reserved', () => {
  const auth = generateSigKey(SigSuite.MLDSA65_ED25519);
  const [a, b, c] = [generateKemKey(), generateKemKey(), generateKemKey()];
  const rot = (o: PublicKey, n: PublicKey, sequence: bigint, reason: number) =>
    issueRotationSequenced({ authority: auth, oldKey: o, newKey: n, sequence, issuedAtMs: 1000n + sequence, oldKeyNotAfterMs: 2000n + sequence, reason });
  assert.throws(() => rot(a.publicKey, b.publicKey, 0n, 1), (e) => e instanceof UvPqError && e.code === 'ENCODE');
  const s0 = newRotationState(auth.publicKey.kid, a.publicKey.kid);
  const ab = rot(a.publicKey, b.publicKey, 1n, RotationReason.Scheduled);
  const s1 = verifyRotationOrdered(ab, auth.publicKey, s0).state;
  const s2 = verifyRotationOrdered(rot(b.publicKey, c.publicKey, 2n, RotationReason.Compromise), auth.publicKey, s1).state;
  assert.ok(s2.currentKid.equals(c.publicKey.kid));
  assert.ok(s0.currentKid.equals(a.publicKey.kid) && s0.sequence === 0n, 'input state unchanged');
  assert.throws(() => verifyRotationOrdered(ab, auth.publicKey, s2), (e) => klass(e) === 'rollback');
  assert.equal(verifyRotationOrdered(rot(c.publicKey, generateKemKey().publicKey, 3n, 1), auth.publicKey, s2).rotation.antiRollback, true);
  // A standalone 0x30 check says plainly that it carries no anti-rollback guarantee, and the state path refuses it.
  const old = issueRotation({ authority: auth, oldKey: a.publicKey, newKey: b.publicKey, issuedAtMs: 1n, oldKeyNotAfterMs: 2n, reason: 1 });
  assert.equal(verifyRotation(old, auth.publicKey).antiRollback, false);
  assert.throws(() => verifyRotationOrdered(old, auth.publicKey, s2), (e) => klass(e) === 'downgrade');
  assert.throws(() => sign(auth, 'uvpq-rotation/seq', Buffer.from('m')), (e) => e instanceof UvPqError && e.code === 'CONTEXT');
});
