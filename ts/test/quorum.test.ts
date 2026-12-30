// Lab R1-2 / R2-2: k-of-n quorum over one (context, message), counting distinct signers (same rule as Rust
// uvpq::objects::verify_quorum and the release root quorum).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MAX_QUORUM_SIGNATURES, SigSuite, UvPqError, generateSigKey, sign, verifyQuorum } from '../src/index.ts';

const code = (fn: () => unknown) => { try { fn(); return 'NO_ERROR'; } catch (e) { if (e instanceof UvPqError) return e.code; throw e; } };

test('R2-2: quorum counts distinct listed signers only', () => {
  const ks = [0, 1, 2, 3].map(() => generateSigKey(SigSuite.MLDSA65_ED25519));
  const set = ks.slice(0, 3).map((k) => k.publicKey);
  const ctx = 'app/treasury-policy';
  const msg = Buffer.from('policy v7');
  const s = ks.map((k) => sign(k, ctx, msg));
  assert.equal(verifyQuorum(set, 2, ctx, msg, [s[0]!, s[1]!]).length, 2);
  assert.equal(verifyQuorum(set, 2, ctx, msg, [s[0]!, s[1]!, s[2]!]).length, 3);
  assert.equal(code(() => verifyQuorum(set, 2, ctx, msg, [s[0]!, s[0]!])), 'AUTH');
  assert.equal(code(() => verifyQuorum(set, 2, ctx, msg, [s[0]!, s[3]!])), 'AUTH');
  assert.equal(code(() => verifyQuorum(set, 2, ctx, msg, [s[0]!, sign(ks[1]!, ctx, Buffer.from('policy v8'))])), 'AUTH');
  assert.equal(code(() => verifyQuorum(set, 2, ctx, msg, [s[0]!, sign(ks[1]!, 'app/other', msg)])), 'AUTH');
  assert.equal(verifyQuorum(set, 2, ctx, msg, [Buffer.alloc(40), s[0]!, s[2]!]).length, 2);
  assert.equal(code(() => verifyQuorum(set, 0, ctx, msg, [s[0]!])), 'POLICY');
  assert.equal(code(() => verifyQuorum(set, 4, ctx, msg, [s[0]!])), 'POLICY');
  assert.equal(code(() => verifyQuorum([set[0]!, set[0]!], 1, ctx, msg, [s[0]!])), 'POLICY');
  assert.equal(code(() => verifyQuorum(set, 1, ctx, msg, Array(MAX_QUORUM_SIGNATURES + 1).fill(s[0]!))), 'DECODE');
  assert.equal(code(() => verifyQuorum(set, 1, 'uvpq-rotation', msg, [s[0]!])), 'CONTEXT');
});
