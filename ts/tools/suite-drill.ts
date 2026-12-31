// Suite-revocation drill (Lab R8-7 / R8-9, 2026-12-30). LAB ONLY: throwaway roots, throwaway releases, a temporary
// directory. It never touches an installed product or a real root set. Drill 0x0102 or 0x0104 only here, never on
// installed products: revoking 0x0104 (root suite) stops their updates, and a 0x0102 drill moves them to the reserve.
//
//   node tools/suite-drill.ts [--rust <path to rust/target/release/examples/release_verify>] [--keep <dir>]
//
// Seven steps, timed. With --rust, the native release verifier is run on the same files at every release check and
// must give the same exit code. The C ABI uses the same core functions (verify_release, verify_revocation_chain); its exits
// are checked in rust/uvpq-ffi/tests/{release,revocation}.rs, not by this tool.
//   1. 2-of-3 root set (A, B, C); with no revocation state a release is refused (exit 3, R8-13); after the signed
//      "baseline" statement (A+B, lists no suite) is verified and stored, a release under 0x0102 is accepted.
//   2. drill revocation of 0x0101 signed by A+B, verified and stored: 0x0101 objects POLICY, 0x0102 objects and the
//      next release accepted.
//   3. second statement also revoking 0x0102, signed by B+C: a 0x0102 release is refused (exit 3); the recovery update,
//      signed by a release key in the pre-installed reserve suite 0x0104 that A+B certify, is accepted (exit 0).
//   4. replay of the first statement: refused as rollback.
//   5. root-set rotation to set 2 (B, C, D), state kept: a 0x0102 release certified by set 2 is still refused, through
//      the updater and after a re-pin to set 2. A rotation alone restores nothing (R8-3).
//   6. restore (R8-9 rule): "restore" under set 1 refused; "restore" signed by B+D under set 2, reached from the pinned
//      set 1 through the signed update (R8-14), accepted; a forged set-2 update is refused (exit 12); the 0x0102
//      release certified by set 2 is accepted again.
//   7. fresh install after the restore (R8-13): an empty state refuses the release; the install accepts the current
//      restore statement (which lists the suites still revoked: 0x0101) as its first state, then accepts the release
//      and refuses 0x0101 objects.
// This shows the mechanism only. Distribution to the products and the 72-hour end-to-end measurement: R8 item 4.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import * as uv from '../src/index.ts';
import {
  Exit, buildManifest, canonicalManifest, certifyReleaseKey, encodeRootSet, generateRole, signManifest, signRootSetUpdate,
  verifyRelease, type VerifyArgs,
} from './release-sign.ts';
import {
  applyRevocation, encodeRevocation, signRevocation, verifyRevocation, verifyRevocationChain, type RevocationState, type SuiteRevocation,
} from './suite-revocation.ts';

const argv = process.argv.slice(2);
const flag = (k: string) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : undefined; };
const rust = flag('--rust');
if (rust !== undefined && !existsSync(rust)) { console.error(`--rust: ${rust} not found`); process.exit(1); }
const keep = flag('--keep');
const work = keep ? resolve(keep) : mkdtempSync(join(tmpdir(), 'uvpq-suite-drill-'));
mkdirSync(work, { recursive: true });

const results: { step: string; ms: number; ok: boolean; detail: string }[] = [];
let failed = 0;
async function step(name: string, body: () => Promise<string> | string): Promise<void> {
  const t = performance.now();
  let ok = true;
  let detail: string;
  try {
    detail = await body();
  } catch (e) {
    ok = false;
    failed++;
    detail = (e as Error).message;
  }
  const ms = Math.round(performance.now() - t);
  results.push({ step: name, ms, ok, detail });
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name} (${ms} ms): ${detail}`);
}
const expect = (cond: boolean, what: string) => { if (!cond) throw new Error(what); };

const [A, B, C, D] = [generateRole('root'), generateRole('root'), generateRole('root'), generateRole('root')];
const release = generateRole('release');
const reserve = generateRole('reserve');
// System clock in both verifiers (the native CLI has no clock argument): releases are dated one minute ago.
const t0 = Date.now() - 60_000;
const set1 = encodeRootSet({ version: 1, k: 2, roots: [A.publicKey, B.publicKey, C.publicKey] });
const set2 = encodeRootSet({ version: 2, k: 2, roots: [B.publicKey, C.publicKey, D.publicKey] });
const dist = join(work, 'dist');
mkdirSync(dist, { recursive: true });
writeFileSync(join(dist, 'app.bin'), Buffer.alloc(4096, 7));
const w = (name: string, b: Uint8Array) => { const p = join(work, name); writeFileSync(p, b); return p; };
type Cert = { bytes: Buffer; path: string };
const certOf = (name: string, bytes: Buffer): Cert => ({ bytes, path: w(name, bytes) });
const cert1 = certOf('cert-1.uvpqrk', certifyReleaseKey({ roots: [A, B], release, issuedAtMs: t0 }));
const certReserve = certOf('cert-reserve.uvpqrk', certifyReleaseKey({ roots: [A, B], release: reserve, previous: release.publicKey, reason: 'suite-migration', issuedAtMs: t0 + 1 }));
const cert2 = certOf('cert-2.uvpqrk', certifyReleaseKey({ roots: [B, D], release, issuedAtMs: t0 + 2 }));
const update12 = signRootSetUpdate(set2, [A, B]);
const files = { set1: w('roots-1.json', set1), set2: w('roots-2.json', set2), update12: w('update-1-2.uvpqrs', update12) };
const tsState = join(work, 'state-ts.json');
const rsState = join(work, 'state-rust.json');

async function rel(sequence: number, key: uv.SecretKey = release) {
  const m = await buildManifest({ product: 'uv-drill', version: `1.0.${sequence}`, channel: 'lab', sequence, dir: dist, createdAt: new Date(t0).toISOString() });
  const manifest = canonicalManifest(m);
  const signature = signManifest(key, manifest);
  const tag = `${sequence}-${key.suite.toString(16)}`;
  return { manifest, signature, mPath: w(`m${tag}.json`, manifest), sPath: w(`m${tag}.json.uvpqsig`, signature) };
}
let revState: RevocationState = { sequence: 0 };
let revFile = 'none';
/** Release check in TypeScript and (with --rust) natively; both must give `want`. */
async function check(r: Awaited<ReturnType<typeof rel>>, o: { pin: 1 | 2; cert: Cert; want: number; update?: boolean }): Promise<string> {
  const a: VerifyArgs = {
    rootSet: o.pin === 1 ? set1 : set2, rootUpdates: o.update ? [update12] : [], cert: o.cert.bytes, manifest: r.manifest,
    signature: r.signature, dir: dist, statePath: tsState, product: 'uv-drill', channel: 'lab', revocation: revState,
  };
  const ts = await verifyRelease(a);
  expect(ts.exit === o.want, `TypeScript exit ${ts.exit}, want ${o.want}: ${ts.message}`);
  let out = `TS exit ${ts.exit}`;
  if (rust) {
    const args = ['verify', '--roots', o.pin === 1 ? files.set1 : files.set2, ...(o.update ? ['--root-update', files.update12] : []),
      '--cert', o.cert.path, '--manifest', r.mPath, '--sig', r.sPath, '--dir', dist, '--state', rsState,
      '--product', 'uv-drill', '--channel', 'lab', '--revocation', revFile];
    const n = spawnSync(resolve(rust), args, { encoding: 'utf8' });
    expect(n.status === o.want, `Rust exit ${n.status}, want ${o.want}: ${(n.stderr || n.stdout).trim()}`);
    out += `, Rust exit ${n.status}`;
  }
  return `${out}${ts.exit ? ` (${ts.message})` : ''}`;
}
const stmt = (rootSetVersion: number, sequence: number, reason: SuiteRevocation['reason'], sig: number[]) =>
  encodeRevocation({ rootSetVersion, sequence, issuedAtMs: t0 + sequence, reason, kem: [], sig, aead: [] });
function accept(set: Buffer, s: Buffer, sigs: Buffer[], updates: Buffer[] = []): SuiteRevocation {
  const r = updates.length ? verifyRevocationChain(set, updates, s, sigs, revState) : verifyRevocation(set, s, sigs, revState);
  revState = { sequence: r.sequence, statement: s }; // store before applying, as the checklist says
  revFile = w(`revocation-${r.sequence}.json`, s);
  return r;
}

const r0 = stmt(1, 1, 'baseline', []);
const r1 = stmt(1, 2, 'drill', [uv.SigSuite.MLDSA65_ED25519]);
const r2 = stmt(1, 3, 'drill', [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.MLDSA87_ED25519]);
const s1 = [signRevocation(A, r1), signRevocation(B, r1)];

await step('1 root set 2-of-3: no revocation state refused; baseline (A+B) stored; release under 0x0102 accepted', async () => {
  const none = await check(await rel(1), { pin: 1, cert: cert1, want: Exit.CHAIN });
  accept(set1, r0, [signRevocation(A, r0), signRevocation(B, r0)]);
  return `no state: ${none}; after baseline: ${await check(await rel(1), { pin: 1, cert: cert1, want: Exit.OK })}`;
});
await step('2 drill revocation of 0x0101 (A+B): 0x0101 POLICY, 0x0102 and the release accepted', async () => {
  const r = accept(set1, r1, s1);
  const policy = applyRevocation(uv.DEFAULT_POLICY, r);
  const k65 = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const k87 = uv.generateSigKey(uv.SigSuite.MLDSA87_ED25519);
  const m = Buffer.from('drill');
  let policyErr = '';
  try { uv.verify(k65.publicKey, 'drill', m, uv.sign(k65, 'drill', m), policy); } catch (e) { policyErr = (e as Error).message; }
  expect(/POLICY/.test(policyErr), `0x0101 object not refused with POLICY (${policyErr || 'accepted'})`);
  expect(uv.verify(k87.publicKey, 'drill', m, uv.sign(k87, 'drill', m), policy), '0x0102 object refused');
  return `0x0101 POLICY, 0x0102 ok, ${await check(await rel(2), { pin: 1, cert: cert1, want: Exit.OK })}`;
});
await step('3 statement also revoking 0x0102 (B+C): 0x0102 release refused, reserve 0x0104 recovery update accepted', async () => {
  accept(set1, r2, [signRevocation(B, r2), signRevocation(C, r2)]);
  const refused = await check(await rel(3), { pin: 1, cert: cert1, want: Exit.CHAIN });
  const recovery = await check(await rel(3, reserve), { pin: 1, cert: certReserve, want: Exit.OK });
  return `0x0102: ${refused}; reserve: ${recovery}`;
});
await step('4 replay of the first statement: rollback', () => {
  try { verifyRevocation(set1, r1, s1, revState); } catch (e) {
    expect(/^rollback/.test((e as Error).message), (e as Error).message);
    return (e as Error).message;
  }
  throw new Error('replay accepted');
});
const r4 = await rel(4);
await step('5 root-set rotation to set 2, state kept: 0x0102 release still refused (updater and re-pin)', async () => {
  const viaUpdater = await check(r4, { pin: 1, cert: cert2, want: Exit.CHAIN, update: true });
  const rePinned = await check(r4, { pin: 2, cert: cert2, want: Exit.CHAIN });
  return `via updater: ${viaUpdater}; re-pinned to set 2: ${rePinned}`;
});
// The restore keeps 0x0101 revoked (it lists the suites still revoked) and brings 0x0102 back.
const restore = stmt(2, 4, 'restore', [uv.SigSuite.MLDSA65_ED25519]);
const sRestore = [signRevocation(B, restore), signRevocation(D, restore)];
await step('6 restore (R8-9/R8-14): refused under set 1 and via a forged set 2; accepted via the signed update; 0x0102 release accepted', async () => {
  const same = stmt(1, 4, 'restore', []);
  let refused = '';
  try { verifyRevocation(set1, same, [signRevocation(A, same), signRevocation(B, same)], revState); } catch (e) { refused = (e as Error).message; }
  expect(/^restore needs a newer root set/.test(refused), `restore under set 1: ${refused || 'accepted'}`);
  const E = generateRole('root');
  const forged = signRootSetUpdate(encodeRootSet({ version: 2, k: 1, roots: [E.publicKey] }), [E]);
  let forgedErr = '';
  try { verifyRevocationChain(set1, [forged], restore, [signRevocation(E, restore)], revState); } catch (e) { forgedErr = (e as Error).message; }
  expect(/root quorum not met for root set 2/.test(forgedErr), `forged set 2: ${forgedErr || 'accepted'}`);
  accept(set1, restore, sRestore, [update12]);
  return `set 1 restore refused; forged set 2 refused; ${await check(r4, { pin: 1, cert: cert2, want: Exit.OK, update: true })}`;
});
await step('7 fresh install after the restore (R8-13): empty state refused; current restore accepted as first state; release accepted', async () => {
  revState = { sequence: 0 };
  revFile = 'none';
  const empty = await check(r4, { pin: 1, cert: cert2, want: Exit.CHAIN, update: true });
  const r = accept(set1, restore, sRestore, [update12]);
  const policy = applyRevocation(uv.DEFAULT_POLICY, r);
  expect(!policy.sig.includes(uv.SigSuite.MLDSA65_ED25519), '0x0101 not revoked on the fresh install');
  expect(policy.sig.includes(uv.SigSuite.MLDSA87_ED25519), '0x0102 still revoked on the fresh install');
  return `empty state: ${empty}; after the restore: 0x0101 revoked, 0x0102 back, ${await check(await rel(5), { pin: 1, cert: cert2, want: Exit.OK, update: true })}`;
});

writeFileSync(join(work, 'drill-report.json'), JSON.stringify({ tool: 'ts/tools/suite-drill.ts', lab: true, rust: Boolean(rust), steps: results }, null, 1) + '\n');
const total = results.reduce((s, r) => s + r.ms, 0);
console.log(`${failed ? 'DRILL FAILED' : 'drill passed'}: ${results.length - failed}/${results.length} steps, ${total} ms${rust ? ', TypeScript and Rust agree' : ''}`);
if (!keep) rmSync(work, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
