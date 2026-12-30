// SPEC §7.4 provenance statements, TypeScript side; same behaviour as rust/uvpq/tests/provenance.rs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as uv from '../src/index.ts';

const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code;
  }
  return 'NO_ERROR';
};

const vdir = path.join(import.meta.dirname, '..', '..', 'vectors');
const V = JSON.parse(fs.readFileSync(path.join(vdir, 'uvpq-provenance-vectors.json'), 'utf8'));
const base = JSON.parse(fs.readFileSync(path.join(vdir, 'uvpq-v1-vectors.json'), 'utf8'));
const signer = uv.decodeSecretKey(Buffer.from(base.keys.signer_mldsa65_ed25519.secret_object, 'hex'), uv.Kind.SigSecretKey);
const pub = signer.publicKey;
const h = (s: string) => Buffer.from(s, 'hex');
const stmtOf = (signed: Buffer): Buffer => signed.subarray(4, 4 + signed.readUInt32BE(0));

test('vectors: chain and media verify; fresh statements are byte-identical', () => {
  const log = V.tool_call_session.map((e: { signed: string }) => h(e.signed));
  assert.equal(uv.verifyToolCallChain(pub, log).length, 3);
  let prev: Buffer = uv.GENESIS;
  for (const e of V.tool_call_session) {
    uv.verifyToolCall(pub, h(e.signed), h(e.input), h(e.output));
    const mine = uv.signToolCall(signer, uv.toolCall(e.agent, e.session, BigInt(e.seq), e.tool, h(e.input), h(e.output), BigInt(e.time_ms), prev));
    assert.equal(stmtOf(mine).toString('hex'), e.statement);
    prev = uv.link(h(e.signed));
  }
  const m = V.media;
  uv.verifyMedia(pub, h(m.signed), h(m.content));
  const mine = uv.signMedia(signer, uv.mediaManifest(m.media_type, h(m.content), m.publisher, BigInt(m.issued_ms), h(m.assertions)));
  assert.equal(stmtOf(mine).toString('hex'), m.statement);
});

test('chain detects drop, reorder, truncation and session mixing', () => {
  const log: Buffer[] = V.tool_call_session.map((e: { signed: string }) => h(e.signed));
  assert.equal(code(() => uv.verifyToolCallChain(pub, [log[0], log[2]])), 'DECODE');
  assert.equal(code(() => uv.verifyToolCallChain(pub, [log[0], log[2], log[1]])), 'DECODE');
  assert.equal(code(() => uv.verifyToolCallChain(pub, log.slice(1))), 'DECODE');
  const other = uv.signToolCall(signer, uv.toolCall('uv-agent/support', 'other', 1n, 't', Buffer.from('x'), Buffer.from('y'), 0n, uv.link(log[0])));
  assert.equal(code(() => uv.verifyToolCallChain(pub, [log[0], other])), 'DECODE');
});

test('io binding, other signer, reserved contexts, type confusion', () => {
  const e = V.tool_call_session[0];
  assert.equal(code(() => uv.verifyToolCall(pub, h(e.signed), Buffer.from('other'), h(e.output))), 'AUTH');
  const mallory = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  assert.equal(code(() => uv.verifyToolCall(mallory.publicKey, h(e.signed), h(e.input), h(e.output))), 'BAD_SIGNATURE');
  assert.equal(code(() => uv.sign(signer, uv.TOOL_CALL_CONTEXT, Buffer.from('x'))), 'CONTEXT');
  assert.equal(code(() => uv.sign(signer, uv.MEDIA_CONTEXT, Buffer.from('x'))), 'CONTEXT');
  assert.notEqual(code(() => uv.verifyMedia(pub, h(e.signed), Buffer.alloc(0))), 'NO_ERROR');
  assert.notEqual(code(() => uv.verifyToolCall(pub, h(V.media.signed), Buffer.alloc(0), Buffer.alloc(0))), 'NO_ERROR');
  const content = h(V.media.content);
  content[3] ^= 1;
  assert.equal(code(() => uv.verifyMedia(pub, h(V.media.signed), content)), 'AUTH');
});

test('empty fields and oversized assertions refused; every bit flip refused', () => {
  assert.equal(code(() => uv.signToolCall(signer, uv.toolCall('', 's', 0n, 't', Buffer.alloc(0), Buffer.alloc(0), 0n, uv.GENESIS))), 'ENCODE');
  assert.equal(code(() => uv.signMedia(signer, uv.mediaManifest('image/png', Buffer.from('x'), 'UV', 0n, Buffer.alloc(64 * 1024 + 1)))), 'ENCODE');
  const e = V.tool_call_session[1];
  const s = h(e.signed);
  for (let i = 0; i < s.length; i += 7) {
    const m = Buffer.from(s);
    m[i] ^= 1 << (i % 8);
    assert.notEqual(code(() => uv.verifyToolCall(pub, m, h(e.input), h(e.output))), 'NO_ERROR', `byte ${i}`);
  }
});

test('R2-1: signed session head refuses a log cut off at the end, an extended log and a foreign head', () => {
  const log: Buffer[] = V.tool_call_session.map((e: { signed: string }) => h(e.signed));
  const full = h(V.session_heads.full.signed);
  const two = h(V.session_heads.first_two.signed);
  assert.equal(uv.verifyToolCallChainWithHead(pub, log, full).head.closed, true);
  assert.equal(uv.verifyToolCallChain(pub, log.slice(0, 2)).length, 2, 'the prefix alone still verifies as a chain');
  assert.equal(code(() => uv.verifyToolCallChainWithHead(pub, log.slice(0, 2), full)), 'DECODE');
  assert.equal(code(() => uv.verifyToolCallChainWithHead(pub, [], full)), 'DECODE');
  assert.equal(uv.verifyToolCallChainWithHead(pub, log.slice(0, 2), two).head.count, 2n);
  assert.equal(code(() => uv.verifyToolCallChainWithHead(pub, log, two)), 'DECODE');
  const e0 = V.tool_call_session[0];
  const other = uv.signSessionHead(signer, uv.sessionHeadFor(log, e0.agent, 's-other', 1n, true));
  assert.equal(code(() => uv.verifyToolCallChainWithHead(pub, log, other)), 'DECODE');
  const stranger = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const foreign = uv.signSessionHead(stranger, uv.sessionHeadFor(log, e0.agent, e0.session, 1n, true));
  assert.equal(code(() => uv.verifyToolCallChainWithHead(pub, log, foreign)), 'BAD_SIGNATURE');
  const fresh = uv.signSessionHead(signer, uv.sessionHeadFor(log, e0.agent, e0.session, 1796774400010n, true));
  assert.equal(stmtOf(fresh).toString('hex'), V.session_heads.full.statement, 'head statement bytes are deterministic');
  assert.equal(code(() => uv.sign(signer, uv.SESSION_HEAD_CONTEXT, Buffer.from('m'))), 'CONTEXT');
});

test('R2-1a: ordered heads refuse an older head, equivocation, another session and anything after close', () => {
  const log: Buffer[] = V.tool_call_session.map((e: { signed: string }) => h(e.signed));
  const e0 = V.tool_call_session[0];
  const hd = (n: number, t: bigint, closed: boolean) => uv.signSessionHead(signer, uv.sessionHeadFor(log.slice(0, n), e0.agent, e0.session, t, closed));
  const cls = (fn: () => unknown) => {
    try { fn(); return 'accept'; } catch (e) {
      const m = /^(?:DECODE: )?(session|rollback|equivocation|closed):/.exec((e as Error).message);
      return m ? m[1] : 'other';
    }
  };
  const [h1, h2] = [hd(1, 1n, false), hd(2, 2n, false)];
  const s1 = uv.verifyToolCallLogOrdered(pub, log.slice(0, 1), h1, {}).state;
  const s2 = uv.verifyToolCallLogOrdered(pub, log.slice(0, 2), h2, s1).state;
  assert.equal(cls(() => uv.verifyToolCallLogOrdered(pub, log.slice(0, 1), h1, s2)), 'rollback');
  assert.equal(cls(() => uv.verifyToolCallLogOrdered(pub, log.slice(0, 2), hd(2, 99n, false), s2)), 'equivocation');
  assert.equal(cls(() => uv.verifyToolCallLogOrdered(pub, log.slice(0, 2), h2, s2)), 'accept');
  const other = uv.signSessionHead(signer, uv.sessionHeadFor(log, e0.agent, 's-other', 5n, false));
  assert.equal(cls(() => uv.verifyToolCallLogOrdered(pub, log, other, s2)), 'session');
  const closed = hd(3, 3n, true);
  const s3 = uv.verifyToolCallLogOrdered(pub, log, closed, s2).state;
  assert.equal(cls(() => uv.verifyToolCallLogOrdered(pub, log, hd(3, 4n, false), s3)), 'closed');
  assert.equal(cls(() => uv.verifyToolCallLogOrdered(pub, log, closed, s3)), 'accept');
  assert.equal(cls(() => uv.verifyToolCallLogOrdered(pub, log.slice(0, 2), hd(3, 5n, false), s2)), 'other');
  // A half-filled state (head without its bytes) is refused, never silently treated as empty.
  assert.throws(() => uv.verifyToolCallLogOrdered(pub, log.slice(0, 2), h2, { head: s2.head }), /state: head and signed/);
});

test('R2-1a: session-head vectors give the stated class and next stored head', () => {
  const SV = JSON.parse(fs.readFileSync(path.join(vdir, 'uvpq-session-head-vectors.json'), 'utf8'));
  const slog: Buffer[] = SV.log.map(h);
  assert.ok(SV.cases.length >= 16);
  for (const c of SV.cases) {
    const state: uv.SessionHeadState = c.stored ? { head: uv.verifySessionHead(pub, h(c.stored)), signed: h(c.stored) } : {};
    let got: string;
    try {
      const r = uv.verifyToolCallLogOrdered(pub, slog.slice(0, c.entries), h(c.head), state);
      got = 'accept';
      assert.equal(r.state.signed!.toString('hex'), c.next, c.name);
    } catch (e) {
      if (e instanceof assert.AssertionError) throw e;
      if (!(e instanceof uv.UvPqError)) throw e;
      const m = /^(?:DECODE: )?(session|rollback|equivocation|closed):/.exec(e.message);
      got = e.code === 'BAD_SIGNATURE' ? 'signature' : m ? m[1]! : e.code === 'DECODE' && /provenance (log|head)/.test(e.message) ? 'chain' : 'parse';
    }
    assert.equal(got, c.expect, c.name);
  }
});
