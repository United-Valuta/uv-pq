// Writes vectors/uvpq-provenance-vectors.json (SPEC §7.4): a 3-entry tool-call session and a media manifest,
// signed with the shared test signer from uvpq-v1-vectors.json. Throwaway test keys only.
// The statement bytes are deterministic (fixed inputs); the signatures are hedged, so other implementations
// check that they produce the same statement bytes and that they verify these signatures.
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as uv from '../src/index.ts';

const dir = path.join(import.meta.dirname, '..', '..', 'vectors');
const base = JSON.parse(fs.readFileSync(path.join(dir, 'uvpq-v1-vectors.json'), 'utf8'));
const signer = uv.decodeSecretKey(Buffer.from(base.keys.signer_mldsa65_ed25519.secret_object, 'hex'), uv.Kind.SigSecretKey);

const stmtOf = (signed: Buffer): Buffer => signed.subarray(4, 4 + signed.readUInt32BE(0));
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

const calls = [0, 1, 2].map((i) => ({
  agent: 'uv-agent/support', session: 's-vector-01', tool: i === 1 ? 'wallet.read' : 'kb.search',
  input: Buffer.from(`{"q":${i}}`), output: Buffer.from(`{"r":"answer ${i}"}`), timeMs: 1796774400000n + BigInt(i),
}));
let prev: Buffer = uv.GENESIS;
const toolCalls = calls.map((c, i) => {
  const signed = uv.signToolCall(signer, uv.toolCall(c.agent, c.session, BigInt(i), c.tool, c.input, c.output, c.timeMs, prev));
  prev = uv.link(signed);
  return { seq: i, agent: c.agent, session: c.session, tool: c.tool, input: hex(c.input), output: hex(c.output), time_ms: c.timeMs.toString(), statement: hex(stmtOf(signed)), signed: hex(signed) };
});

const content = Buffer.from('<!doctype html><title>United Valuta</title><h1>Signed page</h1>\n');
const assertions = Buffer.from('{"ai_generated":false,"kind":"site-page"}');
const media = uv.signMedia(signer, uv.mediaManifest('text/html', content, 'United Valuta', 1796774400000n, assertions));

const out = {
  description: 'UV-PQ provenance statements (SPEC §7.4). Signer: keys.signer_mldsa65_ed25519 of uvpq-v1-vectors.json. Throwaway test key.',
  signer: 'signer_mldsa65_ed25519',
  tool_call_session: toolCalls,
  media: { media_type: 'text/html', publisher: 'United Valuta', issued_ms: '1796774400000', content: hex(content), assertions: hex(assertions), statement: hex(stmtOf(media)), signed: hex(media) },
};
fs.writeFileSync(path.join(dir, 'uvpq-provenance-vectors.json'), JSON.stringify(out, null, 1) + '\n');
console.log('wrote uvpq-provenance-vectors.json');
