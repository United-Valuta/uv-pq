// Streaming seal/open (SPEC §6.2): byte identity with the in-memory seal, interchangeability with
// open(), refusal of truncation / reordering / extension, and the file helpers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as uv from '../src/index.ts';
import { prepareSeal, sealPrepared, sealStreamPrepared } from '../src/envelope.ts';

const CHUNK = 65536;
const CTX = 'uv-test/stream';
const SIZES = [0, 1, 1000, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 5];

async function collect(it: AsyncIterable<Buffer>): Promise<Buffer> {
  const out: Buffer[] = [];
  for await (const b of it) out.push(b);
  return Buffer.concat(out);
}

/** Splits b into pieces of pseudo-random size 1..max (deterministic per seed). */
function* pieces(b: Buffer, max: number, seed = 1): Generator<Buffer> {
  let x = seed;
  let off = 0;
  while (off < b.length) {
    x = (x * 1103515245 + 12345) >>> 0;
    const n = 1 + (x % max);
    yield b.subarray(off, off + n);
    off += n;
  }
}

async function codeOf(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return (e as uv.UvPqError).code ?? String(e);
  }
  return 'NO_ERROR';
}
function codeOfSync(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code ?? String(e);
  }
  return 'NO_ERROR';
}

const alice = uv.generateKemKeyForProfile(uv.Profile.LONG_LIVED);
const bob = uv.generateKemKeyForProfile(uv.Profile.LONG_LIVED);
const carol = uv.generateKemKey(); // X-Wing

test('streamed envelope is byte-identical to the in-memory seal (same prepared core and stanzas)', async () => {
  for (const size of SIZES) {
    for (const max of [1, 7, 4096, CHUNK, 3 * CHUNK]) {
      const pt = randomBytes(size);
      const s = prepareSeal({ context: CTX, recipients: [alice.publicKey, bob.publicKey] });
      const mem = sealPrepared(s, pt);
      const streamed = await collect(sealStreamPrepared(s, pieces(pt, max, size + max)));
      assert.ok(streamed.equals(mem), `size ${size}, pieces <= ${max}`);
      assert.equal(uv.envelopeVersion(mem), 2);
    }
  }
});

test('sealStream output opens with open(); seal() output opens with openStream()', async () => {
  for (const size of SIZES) {
    const pt = randomBytes(size);
    const env1 = await collect(uv.sealStream(pieces(pt, 5000, size), { context: CTX, recipients: [alice.publicKey, carol.publicKey] }));
    assert.ok(uv.open(env1, { context: CTX, keys: [alice] }).plaintext.equals(pt));
    assert.ok(uv.open(env1, { context: CTX, keys: [carol] }).plaintext.equals(pt));
    assert.equal(uv.envelopeVersion(env1), 2);
    const env2 = uv.seal(pt, { context: CTX, recipients: [bob.publicKey] });
    for (const max of [1, 333, CHUNK + 20, 1 << 20]) {
      assert.ok((await collect(uv.openStream(pieces(env2, max, max), { context: CTX, keys: [bob] }))).equals(pt), `size ${size}, pieces <= ${max}`);
    }
  }
});

test('a chained stream of 48 MiB keeps its digest (no whole-buffer path)', async () => {
  const total = 48 * 1024 * 1024 + 123;
  function* gen() {
    let left = total;
    let i = 0;
    while (left > 0) {
      const n = Math.min(left, 100_000);
      yield Buffer.alloc(n, i++ & 0xff);
      left -= n;
    }
  }
  const hIn = createHash('sha256');
  for (const b of gen()) hIn.update(b);
  const hOut = createHash('sha256');
  let n = 0;
  for await (const b of uv.openStream(uv.sealStream(gen(), { context: CTX, recipients: [carol.publicKey] }), { context: CTX, keys: [carol] })) {
    hOut.update(b);
    n += b.length;
  }
  assert.equal(n, total);
  assert.equal(hOut.digest('hex'), hIn.digest('hex'));
});

/** Envelope with 4 records; returns header length and record [start, end) offsets. */
function recordsOf(env: Buffer, headerLen: number): [number, number][] {
  const recs: [number, number][] = [];
  let off = headerLen;
  while (off < env.length) {
    const end = off + 4 + env.readUInt32BE(off);
    recs.push([off, end]);
    off = end;
  }
  return recs;
}

test('truncation, reordering and extension are refused, with the same error code as open()', async () => {
  const pt = randomBytes(3 * CHUNK + 5);
  const s = prepareSeal({ context: CTX, recipients: [alice.publicKey, bob.publicKey] });
  const env = sealPrepared(s, pt);
  const other = uv.seal(randomBytes(10), { context: CTX, recipients: [alice.publicKey] });
  const recs = recordsOf(env, s.header.length);
  assert.equal(recs.length, 4);
  const head = env.subarray(0, s.header.length);
  const rec = (i: number) => env.subarray(recs[i][0], recs[i][1]);
  const cases: [string, Buffer][] = [
    ['header only', Buffer.from(head)],
    ...[1, 2, 3].map((k): [string, Buffer] => [`first ${k} records only (final dropped)`, env.subarray(0, recs[k - 1][1])]),
    ['cut 1 byte', env.subarray(0, env.length - 1)],
    ['cut mid-record', env.subarray(0, recs[2][0] + 1000)],
    ['records 1 and 2 swapped', Buffer.concat([head, rec(0), rec(2), rec(1), rec(3)])],
    ['records 0 and 1 swapped', Buffer.concat([head, rec(1), rec(0), rec(2), rec(3)])],
    ['final record moved forward', Buffer.concat([head, rec(0), rec(3), rec(1), rec(2)])],
    ['final record duplicated', Buffer.concat([env, rec(3)])],
    ['non-final record appended', Buffer.concat([env, rec(1)])],
    ['one zero byte appended', Buffer.concat([env, Buffer.from([0])])],
    ['record of another envelope appended', Buffer.concat([env, other.subarray(other.length - 30)])],
    ['ciphertext bit flipped', (() => { const b = Buffer.from(env); b[recs[1][0] + 100] ^= 1; return b; })()],
  ];
  for (const [name, bad] of cases) {
    const memCode = codeOfSync(() => uv.open(bad, { context: CTX, keys: [alice] }));
    assert.notEqual(memCode, 'NO_ERROR', `open(): ${name}`);
    for (const max of [17, CHUNK]) {
      const streamCode = await codeOf(collect(uv.openStream(pieces(bad, max, 3), { context: CTX, keys: [alice] })));
      assert.equal(streamCode, memCode, `openStream: ${name}`);
    }
  }
  // the intact envelope opens
  assert.ok((await collect(uv.openStream([env], { context: CTX, keys: [bob] }))).equals(pt));
});

test('openStream refuses v1, signed envelopes, wrong context and missing keys; sealStream refuses a signer', async () => {
  const pt = randomBytes(100);
  const signer = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  // v1 (deprecated writer) is opened by open() only
  const v1 = uv.seal(pt, { context: CTX, recipients: [alice.publicKey], version: 1 });
  assert.equal(await codeOf(collect(uv.openStream([v1], { context: CTX, keys: [alice] }))), 'VERSION');
  const signed = uv.seal(pt, { context: CTX, recipients: [alice.publicKey], signer });
  assert.equal(await codeOf(collect(uv.openStream([signed], { context: CTX, keys: [alice], signers: [signer.publicKey] }))), 'DECODE');
  const plain = await collect(uv.sealStream([pt], { context: CTX, recipients: [alice.publicKey] }));
  assert.equal(await codeOf(collect(uv.openStream([plain], { context: CTX, keys: [alice], signers: [signer.publicKey] }))), 'UNSIGNED');
  assert.equal(await codeOf(collect(uv.openStream([plain], { context: 'uv-test/other', keys: [alice] }))), 'CONTEXT');
  assert.equal(await codeOf(collect(uv.openStream([plain], { context: CTX, keys: [bob] }))), 'NO_KEY');
  assert.equal(await codeOf(collect(uv.openStream([Buffer.from('not an envelope at all')], { context: CTX, keys: [alice] }))), 'DECODE');
  const opts = { context: CTX, recipients: [alice.publicKey], signer } as unknown as uv.StreamSealOptions;
  assert.equal(await codeOf(collect(uv.sealStream([pt], opts))), 'ENCODE');
});

test('sealFile / openFile: round trip; a tampered file leaves no output and no partial file', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'uvpq-stream-'));
  try {
    const pt = randomBytes(5 * CHUNK + 77);
    writeFileSync(join(dir, 'in.bin'), pt);
    await uv.sealFile(join(dir, 'in.bin'), join(dir, 'in.uvpq'), { context: CTX, recipients: [alice.publicKey, bob.publicKey] });
    const env = readFileSync(join(dir, 'in.uvpq'));
    assert.ok(uv.open(env, { context: CTX, keys: [bob] }).plaintext.equals(pt));
    await uv.openFile(join(dir, 'in.uvpq'), join(dir, 'out.bin'), { context: CTX, keys: [alice] });
    assert.ok(readFileSync(join(dir, 'out.bin')).equals(pt));
    writeFileSync(join(dir, 'cut.uvpq'), env.subarray(0, env.length - (77 + 20)));
    await assert.rejects(uv.openFile(join(dir, 'cut.uvpq'), join(dir, 'cut.bin'), { context: CTX, keys: [alice] }), { code: 'AUTH' });
    assert.ok(!existsSync(join(dir, 'cut.bin')));
    assert.deepEqual(readdirSync(dir).filter((f) => f.includes('.partial-')), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
