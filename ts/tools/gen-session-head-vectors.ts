// Cross-implementation vectors for ordered session heads (SPEC §7.4, Lab R2-1a). The TypeScript tool makes and
// self-checks them; rust/uvpq/tests/provenance.rs checks the same bytes with the Rust port. Signer: the shared test
// signer of uvpq-v1-vectors.json (throwaway). Each case: the stored head (or none), how many log entries are given,
// the head to check, and the expected class (accept or the error class); for accept also the next stored head.
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as uv from '../src/index.ts';

const dir = path.join(import.meta.dirname, '..', '..', 'vectors');
const base = JSON.parse(fs.readFileSync(path.join(dir, 'uvpq-v1-vectors.json'), 'utf8'));
const signer = uv.decodeSecretKey(Buffer.from(base.keys.signer_mldsa65_ed25519.secret_object, 'hex'), uv.Kind.SigSecretKey);
const stranger = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const [agent, session] = ['uv-agent/support', 's-head-vectors-01'];

let prev: Buffer = uv.GENESIS;
const log: Buffer[] = [0, 1, 2, 3].map((i) => {
  const s = uv.signToolCall(signer, uv.toolCall(agent, session, BigInt(i), 'kb.search', Buffer.from(`in ${i}`), Buffer.from(`out ${i}`), 1796774400000n + BigInt(i), prev));
  prev = uv.link(s);
  return s;
});
const head = (n: number, t: bigint, closed: boolean, opt: { by?: uv.SecretKey; session?: string } = {}) =>
  uv.signSessionHead(opt.by ?? signer, uv.sessionHeadFor(log.slice(0, n), agent, opt.session ?? session, t, closed));
const h0 = head(0, 1n, false);
const h2 = head(2, 2n, false);
const h3 = head(3, 3n, false);
const h4c = head(4, 4n, true);

type Case = { name: string; stored?: string; entries: number; head: string; expect: string; next?: string };
const cases: Case[] = [];
const add = (name: string, stored: Buffer | undefined, entries: number, h: Buffer, expect: string) =>
  cases.push({ name, ...(stored ? { stored: hex(stored) } : {}), entries, head: hex(h), expect });

add('first head of a session', undefined, 2, h2, 'accept');
add('empty log with a GENESIS head', undefined, 0, h0, 'accept');
add('newer head', h2, 3, h3, 'accept');
add('the stored head again (idempotent)', h3, 3, h3, 'accept');
add('closed head', h3, 4, h4c, 'accept');
add('the closed head again', h4c, 4, h4c, 'accept');
add('rollback: older head with a log cut off to match it', h3, 2, h2, 'rollback');
add('equivocation: different head, same count', h3, 3, head(3, 99n, false), 'equivocation');
add('equivocation: same count, closed flag differs', h3, 3, head(3, 3n, true), 'equivocation');
add('another session than the stored one', h3, 4, head(4, 5n, false, { session: 's-other' }), 'session');
add('closed: any other head after the closed one', h4c, 4, head(4, 5n, false), 'closed');
add('closed: a longer-looking head after close is refused too', h4c, 4, head(4, 6n, true), 'closed');
add('fresh head, log shorter than the head', h2, 3, head(4, 7n, false), 'chain');
add('fresh head, log longer than the head', undefined, 4, h3, 'chain');
add('head signed by another key', undefined, 2, head(2, 2n, false, { by: stranger }), 'signature');
add('head truncated', undefined, 2, h2.subarray(0, h2.length - 1), 'parse');

const klass = (e: unknown) => {
  if (!(e instanceof uv.UvPqError)) throw e;
  if (e.code === 'BAD_SIGNATURE') return 'signature';
  if (e.code === 'DECODE') {
    const m = /^(?:DECODE: )?(session|rollback|equivocation|closed):/.exec(e.message);
    if (m) return m[1]!;
    if (/provenance (log|head)/.test(e.message)) return 'chain';
  }
  return 'parse';
};
for (const k of cases) {
  const state: uv.SessionHeadState = k.stored ? { head: uv.verifySessionHead(signer.publicKey, Buffer.from(k.stored, 'hex')), signed: Buffer.from(k.stored, 'hex') } : {};
  let got: string;
  try {
    const r = uv.verifyToolCallLogOrdered(signer.publicKey, log.slice(0, k.entries), Buffer.from(k.head, 'hex'), state);
    got = 'accept';
    k.next = hex(r.state.signed!);
  } catch (e) { got = klass(e); }
  if (got !== k.expect) throw new Error(`TS self-check: ${k.name}: got ${got}, want ${k.expect}`);
}
fs.writeFileSync(path.join(dir, 'uvpq-session-head-vectors.json'), JSON.stringify({
  about: 'UV-PQ ordered session heads (SPEC §7.4, Lab R2-1a), cross-implementation vectors (TS verifyToolCallLogOrdered = Rust provenance::verify_tool_call_log_ordered). Signer: keys.signer_mldsa65_ed25519 of uvpq-v1-vectors.json (throwaway). log = the session entries; a case gives the first `entries` of them. stored = the head in the stored state (absent: none). expect = accept or the class (session, rollback, equivocation, closed, chain, signature, parse); next = the stored head after an accepted case.',
  signer: 'signer_mldsa65_ed25519', log: log.map(hex), cases,
}, null, 1) + '\n');
console.log(`wrote ${cases.length} cases; TypeScript self-check passed`);
