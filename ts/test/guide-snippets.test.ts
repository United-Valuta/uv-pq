// DEVELOPER_GUIDE snippets (provenance, verifyMany): if this breaks, update the guide too.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';

test('DEVELOPER_GUIDE provenance + verifyMany snippets run as documented', () => {
  const routerKey = uv.generateSigKey(0x0101);
  const calls = [{ tool: 'a', input: Buffer.from('i0'), output: Buffer.from('o0') }, { tool: 'b', input: Buffer.from('i1'), output: Buffer.from('o1') }];
  let prev: Buffer = uv.GENESIS; const log: Buffer[] = [];
  for (const [seq, call] of calls.entries()) { const s = uv.signToolCall(routerKey, uv.toolCall('uv-agent/support', 's1', BigInt(seq), call.tool, call.input, call.output, BigInt(Date.now()), prev)); log.push(s); prev = uv.link(s); }
  uv.verifyToolCall(routerKey.publicKey, log[0], calls[0].input, calls[0].output);
  assert.throws(() => uv.verifyToolCall(routerKey.publicKey, log[0], calls[0].input, Buffer.from('x')), (e: uv.UvPqError) => e.code === 'AUTH');
  uv.verifyToolCallChain(routerKey.publicKey, log);
  assert.throws(() => uv.verifyToolCallChain(routerKey.publicKey, [log[1], log[0]]), (e: uv.UvPqError) => e.code === 'DECODE');
  const html = Buffer.from('<h1>UV</h1>');
  const m = uv.signMedia(routerKey, uv.mediaManifest('text/html', html, 'United Valuta', BigInt(Date.now()), Buffer.from('{}')));
  uv.verifyMedia(routerKey.publicKey, m, html);
  assert.throws(() => uv.verifyMedia(routerKey.publicKey, m, Buffer.from('<h1>UW</h1>')), (e: uv.UvPqError) => e.code === 'AUTH');
  assert.throws(() => uv.sign(routerKey, 'uvpq-provenance/media', html), (e: uv.UvPqError) => e.code === 'CONTEXT');
  const votes = [0, 1, 2].map(() => uv.generateSigKey(0x0102));
  const vote = Buffer.from('vote');
  const ok = uv.verifyMany('uvn/vote/test', vote, votes.map((k) => [k.publicKey, uv.sign(k, 'uvn/vote/test', vote)] as const));
  assert.deepEqual(ok, [true, true, true]);
});
