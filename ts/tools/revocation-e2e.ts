// End-to-end revocation delivery measurement (Lab R8 item 4, 2026-12-31). LAB ONLY: throwaway roots, simulated
// products on one machine, a loopback HTTP server as the publication point. Nothing here touches a real product.
//
//   node tools/revocation-e2e.ts [--products 6] [--poll-ms 2000] [--assumed-poll-hours 24] [--out report.json]
//
// What it measures, from the moment of the decision to revoke 0x0101:
//   sign   k = 2 of 3 roots sign the statement (SLH-DSA-256s + Ed25519, the slow step of the ceremony);
//   pack   the feed is built and published (the served bytes are replaced);
//   per product: the time until it has fetched the feed, verified it against its INSTALLED root set and stored state
//   (verifyRevocationChain, R8-13/R8-14), stored the statement and refuses a 0x0101 signature with POLICY.
// Each simulated product starts as a fresh install: it holds no state, first takes the baseline shipped in its
// "installer" (R8-13), and only then polls the feed. One product is cut off for its first polls (HTTP 503) to show
// that it keeps its state and retries; one is served a forged feed first (a statement signed by an outsider root),
// which it must refuse while keeping its state.
//
// The 72-hour target is decision -> no product accepts the suite. Here the poll interval is scaled down to seconds;
// the report gives the measured latencies and, separately, the worst case for a product polling every
// --assumed-poll-hours (an ASSUMPTION for products that do not exist yet, not a measured fact):
//   worst = sign + pack + assumed poll interval + max measured verify-and-store time.
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as uv from '../src/index.ts';
import { encodeRootSet, generateRole } from './release-sign.ts';
import { encodeFeed, pullFeed, pullExit, storeStatement } from './revocation-feed.ts';
import { applyRevocation, encodeRevocation, parseRevocation, signRevocation, type SuiteRevocation } from './suite-revocation.ts';

const argv = process.argv.slice(2);
const flag = (k: string, d: string) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1]! : d; };
const PRODUCTS = Number(flag('--products', '6'));
const POLL_MS = Number(flag('--poll-ms', '2000'));
const ASSUMED_POLL_H = Number(flag('--assumed-poll-hours', '24'));
const OUT = flag('--out', '');
const TIMEOUT_MS = 10 * 60_000;
if (!(PRODUCTS >= 3 && POLL_MS >= 100 && ASSUMED_POLL_H > 0)) { console.error('--products >= 3, --poll-ms >= 100, --assumed-poll-hours > 0'); process.exit(1); }

const work = mkdtempSync(join(tmpdir(), 'uvpq-revocation-e2e-'));
const [A, B, C, E] = [generateRole('root'), generateRole('root'), generateRole('root'), generateRole('root')];
const set1 = encodeRootSet({ version: 1, k: 2, roots: [A.publicKey, B.publicKey, C.publicKey] });
const t0 = Date.now();
const stmt = (sequence: number, reason: SuiteRevocation['reason'], sig: number[]) =>
  encodeRevocation({ rootSetVersion: 1, sequence, issuedAtMs: t0 + sequence, reason, kem: [], sig, aead: [] });

// The installer ships the current statement: a baseline (nothing revoked yet).
const baseline = stmt(1, 'baseline', []);
const installerFeed = encodeFeed({ statement: baseline, signatures: [signRevocation(A, baseline), signRevocation(B, baseline)], rootUpdates: [] });
let served = installerFeed;

// Publication point: one URL, bytes swapped atomically on publish. Product 1 is "offline" for its first 3 polls.
const polls = new Map<string, number>();
const server = createServer((req, res) => {
  const who = req.headers['x-product'] as string;
  const n = (polls.get(who) ?? 0) + 1;
  polls.set(who, n);
  if (who === 'lab-product-1' && n <= 3) { res.writeHead(503); res.end(); return; }
  res.writeHead(200, { 'content-type': 'application/json', 'content-length': served.length });
  res.end(served);
});
await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
const port = (server.address() as { port: number }).port;
const url = `http://127.0.0.1:${port}/revocation-feed.json`;

// A 0x0101 signature each product must refuse once the revocation is in force.
const k65 = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const probe = Buffer.from('revocation probe');
const probeSig = uv.sign(k65, 'e2e', probe);
const refuses0101 = (st: Buffer | undefined) => {
  if (!st) return false;
  const policy = applyRevocation(uv.DEFAULT_POLICY, parseRevocation(st));
  try { uv.verify(k65.publicKey, 'e2e', probe, probeSig, policy); return false; } catch (e) { return /POLICY/.test((e as Error).message); }
};

type Product = { name: string; statePath: string; installedAt?: number; acceptedAt?: number; refusedAt?: number; errors: string[]; verifyMs: number[]; forgedRefused?: boolean };
const products: Product[] = Array.from({ length: PRODUCTS }, (_, i) => ({ name: `lab-product-${i + 1}`, statePath: join(work, `p${i + 1}.statement`), errors: [], verifyMs: [] }));
let decisionAt = 0;
let stop = false;

async function run(p: Product, idx: number): Promise<void> {
  // Fresh install: no state; take the installer's statement first (R8-13), verified like any feed.
  const r0 = pullFeed(installerFeed, set1, undefined);
  storeStatement(p.statePath, r0.state.statement!);
  p.installedAt = Date.now();
  // Product 2 is first served a forged feed (statement signed by an outsider root) by a hostile mirror.
  if (idx === 1) {
    const forged = stmt(2, 'drill', [uv.SigSuite.MLDSA65_ED25519]);
    try {
      pullFeed(encodeFeed({ statement: forged, signatures: [signRevocation(E, forged), signRevocation(A, forged)], rootUpdates: [] }), set1, readFileSync(p.statePath));
      p.forgedRefused = false;
    } catch (e) {
      p.forgedRefused = pullExit(e) === 12;
    }
  }
  await new Promise((r) => setTimeout(r, Math.floor(Math.random() * POLL_MS)));
  while (!stop) {
    try {
      const bytes = await fetchFeedAs(p.name);
      const t = performance.now();
      const r = pullFeed(bytes, set1, existsSync(p.statePath) ? readFileSync(p.statePath) : undefined);
      if (r.status === 'accepted') storeStatement(p.statePath, r.state.statement!);
      p.verifyMs.push(performance.now() - t);
      if (decisionAt && r.status === 'accepted' && p.acceptedAt === undefined) p.acceptedAt = Date.now();
      if (decisionAt && p.refusedAt === undefined && refuses0101(readFileSync(p.statePath))) { p.refusedAt = Date.now(); return; }
    } catch (e) {
      p.errors.push(`${new Date().toISOString()} exit ${pullExit(e)}: ${(e as Error).message}`);
    }
    await new Promise((r) => setTimeout(r, POLL_MS));
  }
}
async function fetchFeedAs(name: string): Promise<Buffer> {
  const r = await fetch(url, { headers: { 'x-product': name }, signal: AbortSignal.timeout(30_000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

const runs = products.map((p, i) => run(p, i));
await new Promise((r) => setTimeout(r, 2 * POLL_MS)); // products installed and polling the baseline

// Decision: revoke 0x0101 (reason "drill").
decisionAt = Date.now();
const tSign = performance.now();
const drill = stmt(2, 'drill', [uv.SigSuite.MLDSA65_ED25519]);
const sigs = [signRevocation(A, drill), signRevocation(B, drill)];
const signMs = performance.now() - tSign;
const tPack = performance.now();
served = encodeFeed({ statement: drill, signatures: sigs, rootUpdates: [] });
const packMs = performance.now() - tPack;
const publishedAt = Date.now();

const deadline = Date.now() + TIMEOUT_MS;
while (products.some((p) => p.refusedAt === undefined) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 200));
stop = true;
await Promise.allSettled(runs);
server.close();

const lat = products.map((p) => (p.refusedAt ?? NaN) - decisionAt);
const maxVerify = Math.max(...products.flatMap((p) => p.verifyMs));
const allOk = products.every((p) => p.refusedAt !== undefined) && products[1]!.forgedRefused === true;
const worstH = (signMs + packMs + ASSUMED_POLL_H * 3600_000 + maxVerify) / 3600_000;
const report = {
  tool: 'ts/tools/revocation-e2e.ts', lab: true, simulated: true, products: PRODUCTS, pollMs: POLL_MS,
  signMs: Math.round(signMs), packMs: Math.round(packMs), publishAfterDecisionMs: publishedAt - decisionAt,
  perProduct: products.map((p, i) => ({
    name: p.name, decisionToRefuseMs: lat[i], polls: polls.get(p.name) ?? 0, errors: p.errors.length,
    firstErrors: p.errors.slice(0, 3), maxVerifyMs: Math.round(Math.max(...p.verifyMs, 0) * 10) / 10,
    ...(i === 1 ? { forgedFeedRefusedWithQuorum: p.forgedRefused } : {}),
  })),
  maxDecisionToRefuseMs: Math.max(...lat),
  assumption: { pollHours: ASSUMED_POLL_H, note: 'products polling at this interval do not exist yet; this is a bound, not a measurement' },
  worstCaseHoursAtAssumedPoll: Math.round(worstH * 1000) / 1000,
  within72h: worstH <= 72,
  passed: allOk,
};
if (OUT) writeFileSync(OUT, JSON.stringify(report, null, 1) + '\n');
for (const p of report.perProduct) console.log(`${p.name}: decision -> refuses 0x0101 in ${p.decisionToRefuseMs} ms, ${p.polls} polls, ${p.errors} error(s)${'forgedFeedRefusedWithQuorum' in p ? `, forged feed refused (quorum): ${p.forgedFeedRefusedWithQuorum}` : ''}`);
console.log(`sign ${report.signMs} ms, pack ${report.packMs} ms, max decision -> refuse ${report.maxDecisionToRefuseMs} ms (poll ${POLL_MS} ms)`);
console.log(`worst case with a ${ASSUMED_POLL_H} h poll (assumption): ${report.worstCaseHoursAtAssumedPoll} h, within 72 h: ${report.within72h}`);
console.log(allOk ? 'e2e passed' : 'E2E FAILED');
rmSync(work, { recursive: true, force: true });
process.exit(allOk ? 0 : 1);
