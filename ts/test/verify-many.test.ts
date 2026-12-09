// verifyMany: same contract as Rust uvpq::objects::verify_many (per-item result, no throw except reserved context).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';

test('verifyMany: per-item results, forged/swapped/garbage are false, reserved context throws', () => {
  const ctx = 'uvn/vote/test';
  const vote = Buffer.alloc(72, 7);
  const keys = [0, 1, 2, 3, 4].map(() => uv.generateSigKey(0x0101));
  const sigs = keys.map((k) => uv.sign(k, ctx, vote));
  const items = keys.map((k, i) => [k.publicKey, sigs[i]] as const);
  assert.deepEqual(uv.verifyMany(ctx, vote, items), [true, true, true, true, true]);
  const bad = sigs.map((s) => Buffer.from(s));
  bad[4][bad[4].length - 1] ^= 1;
  bad[0] = sigs[1];
  bad[1] = Buffer.from([1, 2, 3]);
  assert.deepEqual(uv.verifyMany(ctx, vote, keys.map((k, i) => [k.publicKey, bad[i]] as const)), [false, false, true, true, false]);
  assert.deepEqual(uv.verifyMany(ctx, Buffer.from('other vote'), items), [false, false, false, false, false]);
  assert.deepEqual(uv.verifyMany('uvn/vote/other', vote, items), [false, false, false, false, false]);
  assert.deepEqual(uv.verifyMany(ctx, vote, []), []);
  assert.throws(() => uv.verifyMany('uvpq-seal/x', vote, items), (e: uv.UvPqError) => e.code === 'CONTEXT');
});
