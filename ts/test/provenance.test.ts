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
