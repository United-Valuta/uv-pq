// Log checkpoints: a hybrid (ML-DSA-87 + Ed25519) signature over the head of an HMAC hash chain, as used by audit logs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import * as uv from '../src/index.ts';

const code = (c: string) => (e: unknown) => e instanceof uv.UvPqError && e.code === c;

// An audit log as UV services keep it: each entry's MAC covers the previous MAC (HMAC-SHA256 chain).
const macKey = Buffer.alloc(32, 9);
function chain(entries: string[]): Buffer[] {
  const heads: Buffer[] = [];
  let prev = Buffer.alloc(32);
  for (const e of entries) {
    prev = createHmac('sha256', macKey).update(prev).update(e).digest();
    heads.push(prev);
  }
  return heads;
}

const key = uv.generateSigKey(uv.SigSuite.MLDSA87_ED25519);
const other = uv.generateSigKey(uv.SigSuite.MLDSA87_ED25519);
const entries = ['login user=1', 'grant role=ops', 'export report', 'logout user=1', 'rotate key'];
const heads = chain(entries);

function checkpoints(points: { size: number; time: number }[], log = 'uv-audit/auth'): Buffer[] {
  const out: Buffer[] = [];
  let prev: Buffer = uv.GENESIS;
  points.forEach((p, i) => {
    const signed = uv.signCheckpoint(key, { log, seq: BigInt(i), size: BigInt(p.size), head: heads[p.size - 1], timeMs: BigInt(p.time), prev });
    prev = uv.link(signed);
    out.push(signed);
  });
  return out;
}

test('checkpoints over an HMAC chain verify with the public key; the head ties them to the entries', () => {
  const cps = checkpoints([{ size: 3, time: 1000 }, { size: 5, time: 2000 }, { size: 5, time: 3000 }]);
  const got = uv.verifyCheckpointChain(key.publicKey, cps);
  assert.equal(got.length, 3);
  assert.equal(got[1].size, 5n);
  // whoever holds the MAC key recomputes the head from the stored entries
  assert.ok(got[1].head.equals(chain(entries)[4]));
  // a rewritten entry no longer matches the signed head
  const rewritten = chain(['login user=1', 'grant role=admin', 'export report', 'logout user=1', 'rotate key']);
  assert.ok(!got[1].head.equals(rewritten[4]));
  assert.equal(uv.CHECKPOINT_CONTEXT, 'uvpq-provenance/log-checkpoint');
});

test('missing, reordered, forked, shrinking and time-reversed checkpoints are refused', () => {
  const cps = checkpoints([{ size: 3, time: 1000 }, { size: 4, time: 2000 }, { size: 5, time: 3000 }]);
  assert.throws(() => uv.verifyCheckpointChain(key.publicKey, [cps[0], cps[2]]), code('DECODE'));
  assert.throws(() => uv.verifyCheckpointChain(key.publicKey, [cps[1], cps[0], cps[2]]), code('DECODE'));
  // fork: same size, different head, correctly chained and signed
  const s0 = uv.signCheckpoint(key, { log: 'l', seq: 0n, size: 3n, head: heads[2], timeMs: 1n, prev: uv.GENESIS });
  const fork = uv.signCheckpoint(key, { log: 'l', seq: 1n, size: 3n, head: heads[1], timeMs: 2n, prev: uv.link(s0) });
  assert.throws(() => uv.verifyCheckpointChain(key.publicKey, [s0, fork]), code('AUTH'));
  const shrink = uv.signCheckpoint(key, { log: 'l', seq: 1n, size: 2n, head: heads[1], timeMs: 2n, prev: uv.link(s0) });
  assert.throws(() => uv.verifyCheckpointChain(key.publicKey, [s0, shrink]), code('AUTH'));
  const back = uv.signCheckpoint(key, { log: 'l', seq: 1n, size: 4n, head: heads[3], timeMs: 0n, prev: uv.link(s0) });
  assert.throws(() => uv.verifyCheckpointChain(key.publicKey, [s0, back]), code('AUTH'));
  const otherLog = uv.signCheckpoint(key, { log: 'm', seq: 1n, size: 4n, head: heads[3], timeMs: 2n, prev: uv.link(s0) });
  assert.throws(() => uv.verifyCheckpointChain(key.publicKey, [s0, otherLog]), code('DECODE'));
});

test('signatures: wrong key, flipped bytes and other contexts are refused; policy applies', () => {
  const [cp] = checkpoints([{ size: 2, time: 5 }]);
  assert.throws(() => uv.verifyCheckpoint(other.publicKey, cp), code('BAD_SIGNATURE'));
  for (const i of [12, 40, cp.length - 1]) {
    const bad = Buffer.from(cp);
    bad[i] ^= 1;
    assert.throws(() => uv.verifyCheckpoint(key.publicKey, bad));
  }
  // a tool-call statement signed by the same key is not a checkpoint
  const tc = uv.signToolCall(key, uv.toolCall('a', 's', 0n, 't', Buffer.from('i'), Buffer.from('o'), 1n, uv.GENESIS));
  assert.throws(() => uv.verifyCheckpoint(key.publicKey, tc));
  // ML-DSA-65 key under the category-5 policy: refused
  const k65 = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const cp65 = uv.signCheckpoint(k65, { log: 'l', seq: 0n, size: 1n, head: heads[0], timeMs: 1n, prev: uv.GENESIS });
  assert.equal(uv.verifyCheckpoint(k65.publicKey, cp65).size, 1n);
  assert.throws(() => uv.verifyCheckpoint(k65.publicKey, cp65, uv.CAT5_POLICY), code('POLICY'));
});

test('encoding limits and witness consistency', () => {
  const base = { log: 'l', seq: 0n, size: 1n, timeMs: 1n, prev: uv.GENESIS };
  assert.throws(() => uv.signCheckpoint(key, { ...base, head: Buffer.alloc(15) }), code('ENCODE'));
  assert.throws(() => uv.signCheckpoint(key, { ...base, head: Buffer.alloc(65) }), code('ENCODE'));
  assert.throws(() => uv.signCheckpoint(key, { ...base, log: '', head: heads[0] }), code('ENCODE'));
  const sha = createHash('sha512').update('merkle root').digest();
  assert.equal(uv.verifyCheckpoint(key.publicKey, uv.signCheckpoint(key, { ...base, head: sha })).head.length, 64);
  const a = { ...base, size: 3n, head: heads[2] };
  assert.ok(uv.checkpointsConsistent(a, { ...a }));
  assert.ok(uv.checkpointsConsistent(a, { ...a, seq: 1n, size: 4n, head: heads[3] }));
  assert.ok(!uv.checkpointsConsistent(a, { ...a, seq: 1n, head: heads[1] }), 'same size, other head = fork');
  assert.ok(!uv.checkpointsConsistent(a, { ...a, seq: 1n, size: 2n, head: heads[1] }), 'later checkpoint, smaller log');
  assert.ok(!uv.checkpointsConsistent(a, { ...a, log: 'other' }));
});
