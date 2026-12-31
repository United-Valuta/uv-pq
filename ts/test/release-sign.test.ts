// Release and update signing (tools/release-sign.ts, migration-plan item 2.1): k-of-n root set -> release-key
// statement -> manifest signature, file hashes, anti-rollback state, product/channel binding, exit codes.
// Generated throwaway keys only; signing for real releases happens offline. SLH-DSA-256s signing is slow, so
// one-root-fewer and duplicate cases are made by editing the signature list of an existing bundle.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as uv from '../src/index.ts';
import {
  BundleType, Exit, KEY_CONTEXT, buildManifest, canonicalManifest, certifyReleaseKey, cosign, encodeBundle, encodeRootSet, generateRole,
  mergeBundles, parseBundle, parseManifest, parseRootSet, refuseInsideGitWorkTree, requestReleaseKey, signManifest, signRootSetUpdate, verifyRelease,
} from '../tools/release-sign.ts';
import type { Manifest, VerifyArgs } from '../tools/release-sign.ts';
import { encodeRevocation } from '../tools/suite-revocation.ts';

const TOOL = new URL('../tools/release-sign.ts', import.meta.url);
const work = mkdtempSync(join(tmpdir(), 'uvpq-release-'));
test.after(() => rmSync(work, { recursive: true, force: true }));

// Three offline roots (0x0104), 2-of-3; one outsider root; one release key (0x0102).
const [rootA, rootB, rootC, rootD] = [generateRole('root'), generateRole('root'), generateRole('root'), generateRole('root')];
const release = generateRole('release');
const t0 = 1_800_000_000_000;
const set1 = encodeRootSet({ version: 1, k: 2, roots: [rootA.publicKey, rootB.publicKey, rootC.publicKey] });
const cert = certifyReleaseKey({ roots: [rootA, rootB], release, issuedAtMs: t0 }); // signatures [A, B]
const certParts = parseBundle(cert, BundleType.ReleaseKey);
const [sigA, sigB] = certParts.signatures;
const withSigs = (sigs: Buffer[]) => encodeBundle({ ...certParts, signatures: sigs });

let n = 0;
function artifacts(files: Record<string, string | Buffer>): string {
  const d = join(work, `a${n++}`);
  for (const [p, c] of Object.entries(files)) {
    mkdirSync(join(d, ...p.split('/').slice(0, -1)), { recursive: true });
    writeFileSync(join(d, ...p.split('/')), c);
  }
  return d;
}
const freshState = () => join(work, `state${n++}.json`);

async function release1(opts: { dir?: string; sequence?: number; product?: string; channel?: string; version?: string } = {}) {
  const dir = opts.dir ?? artifacts({ 'uv-browser-setup.exe': Buffer.alloc(70_000, 7), 'docs/README.txt': 'hello' });
  const m = await buildManifest({
    product: opts.product ?? 'uv-browser', version: opts.version ?? '1.4.0', channel: opts.channel ?? 'stable',
    sequence: opts.sequence ?? 1, dir, createdAt: '2027-01-01T00:00:00.000Z',
  });
  const manifest = canonicalManifest(m);
  return { dir, m, manifest, signature: signManifest(release, manifest) };
}
const NOW = Date.parse('2027-01-02T00:00:00.000Z');
// Lab R8-13: every verifier holds a signed revocation state; before any revocation a "baseline" listing no suites.
const BASELINE = encodeRevocation({ rootSetVersion: 1, sequence: 1, issuedAtMs: 1_800_000_000_000, reason: 'baseline', kem: [], sig: [], aead: [] });
function args(r: { dir: string; manifest: Buffer; signature: Buffer }, statePath: string, over: Partial<VerifyArgs> = {}): VerifyArgs {
  return { rootSet: set1, cert, manifest: r.manifest, signature: r.signature, dir: r.dir, statePath, product: 'uv-browser', channel: 'stable', nowMs: NOW, revocation: { sequence: 1, statement: BASELINE }, ...over };
}

test('Lab R8-1: an accepted suite revocation is honoured; revoking the release or root suite refuses every release', async () => {
  const r = await release1();
  const rev = (sig: number[], sequence = 3) => ({
    sequence,
    statement: encodeRevocation({ rootSetVersion: 1, sequence: 3, issuedAtMs: 1_800_000_000_000, reason: 'drill', kem: [], sig, aead: [] }),
  });
  let res = await verifyRelease(args(r, freshState(), { revocation: rev([uv.SigSuite.MLDSA87_ED25519]) }));
  assert.equal(res.exit, Exit.CHAIN, res.message);
  assert.match(res.message, /release key suite 0x0102 is revoked/);
  // Lab R8 retest: the pre-installed reserve suite 0x0104 lets the installed verifier take the recovery update.
  const reserve = generateRole('reserve');
  const rcert = certifyReleaseKey({ roots: [rootA, rootB], release: reserve, previous: release.publicKey, reason: 'suite-migration', issuedAtMs: t0 + 1 });
  const rsig = signManifest(reserve, r.manifest);
  res = await verifyRelease(args(r, freshState(), { cert: rcert, signature: rsig, revocation: rev([uv.SigSuite.MLDSA87_ED25519]) }));
  assert.equal(res.exit, Exit.OK, `reserve recovery: ${res.message}`);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: rcert, signature: r.signature, revocation: rev([uv.SigSuite.MLDSA87_ED25519]) }))).exit, Exit.SIGNATURE);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: rcert, signature: rsig, revocation: rev([uv.SigSuite.MLDSA87_ED25519, uv.SigSuite.SLHDSA256S_ED25519]) }))).exit, Exit.CHAIN);
  const rootAsRelease = certifyReleaseKey({ roots: [rootA, rootB], release: rootA, issuedAtMs: t0 + 2 });
  res = await verifyRelease(args(r, freshState(), { cert: rootAsRelease, signature: signManifest(rootA, r.manifest) }));
  assert.equal(res.exit, Exit.CHAIN, res.message);
  assert.match(res.message, /a root key cannot be the release key/);
  res = await verifyRelease(args(r, freshState(), { revocation: rev([uv.SigSuite.SLHDSA256S_ED25519]) }));
  assert.equal(res.exit, Exit.CHAIN, res.message);
  assert.match(res.message, /root suite 0x0104 is revoked/);
  assert.equal((await verifyRelease(args(r, freshState(), { revocation: rev([0x0101]) }))).exit, Exit.OK);
  assert.equal((await verifyRelease(args(r, freshState(), { revocation: { sequence: 3 } }))).exit, Exit.CHAIN, 'sequence without statement');
  assert.equal((await verifyRelease(args(r, freshState(), { revocation: rev([0x0101], 2) }))).exit, Exit.CHAIN, 'sequence differs');
  assert.equal((await verifyRelease(args(r, freshState(), { revocation: { sequence: 3, statement: Buffer.from('{}') } }))).exit, Exit.CHAIN, 'junk statement');
  for (const bad of [{}, { sequence: NaN }, [], { sequence: -1 }]) { // Lab R8-11: not "none accepted"
    assert.equal((await verifyRelease(args(r, freshState(), { revocation: bad as never }))).exit, Exit.USAGE, JSON.stringify(bad));
  }
  const missing = { ...args(r, freshState()) } as Partial<VerifyArgs>;
  delete missing.revocation;
  assert.equal((await verifyRelease(missing as VerifyArgs)).exit, Exit.USAGE, 'revocation is required at run time');
});

test('round trip 2-of-3: canonical manifest and root set, quorum, signature, hashes, state advances', async (t) => {
  const r = await release1();
  const state = freshState();
  const res = await verifyRelease(args(r, state));
  assert.equal(res.exit, Exit.OK, res.message);
  assert.deepEqual(parseManifest(r.manifest), r.m);
  assert.deepEqual(r.m.files.map((f) => f.path), ['docs/README.txt', 'uv-browser-setup.exe']);
  assert.equal(r.m.files[1].size, 70_000);
  assert.match(r.manifest.toString('utf8'), /^\{"product":"uv-browser","version":"1.4.0","channel":"stable","files":\[\{"path":"docs\/README.txt","size":5,"sha256":"[0-9a-f]{64}","sha3_512":"[0-9a-f]{128}"\}/);
  assert.match(set1.toString('utf8'), /^\{"format":"uv-release-rootset\/1","version":1,"k":2,"roots":\["[0-9a-f]+","[0-9a-f]+","[0-9a-f]+"\]\}$/);
  assert.equal(parseRootSet(set1).roots.length, 3);
  assert.equal(uv.parseSignature(r.signature).suite, uv.SigSuite.MLDSA87_ED25519);
  assert.equal(uv.parseSignature(r.signature).context, 'uv-release/manifest');
  assert.equal(uv.parseSignature(sigA).context, KEY_CONTEXT);
  const s = JSON.parse(readFileSync(state, 'utf8'));
  assert.deepEqual(Object.keys(s), ['format', 'certIssuedAtMs', 'rootSetVersion', 'rootSetSha256', 'channels']);
  assert.equal(s.channels['uv-browser/stable'].sequence, 1);
  assert.equal(s.certIssuedAtMs, String(t0));
  assert.equal(s.rootSetVersion, 1);
  // all three roots also verify
  const all3 = cosign(cert, rootC);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: all3 }))).exit, Exit.OK);
  t.diagnostic(`sizes: manifest(2 files) ${r.manifest.length} B, signature ${r.signature.length} B, root set ${set1.length} B, release-key statement with 2 root signatures ${cert.length} B`);
});

test('root quorum: 1 of 3, duplicate root signature, unknown root and wrong context are refused (exit 12)', async () => {
  const r = await release1();
  const q = async (c: Buffer) => (await verifyRelease(args(r, freshState(), { cert: c }))).exit;
  assert.equal(await q(withSigs([sigA])), Exit.QUORUM);
  assert.equal(await q(withSigs([sigB])), Exit.QUORUM);
  assert.equal(await q(withSigs([])), Exit.QUORUM);
  assert.equal(await q(withSigs([sigA, sigA])), Exit.QUORUM, 'the same root twice counts once');
  assert.equal(await q(withSigs([sigA, sigA, sigA])), Exit.QUORUM);
  const sigD = uv.sign(rootD, KEY_CONTEXT, certParts.statement);
  assert.equal(await q(withSigs([sigA, sigD])), Exit.QUORUM, 'a root outside the pinned set does not count');
  const wrongCtx = uv.sign(rootB, 'uv-release/root-set', certParts.statement);
  assert.equal(await q(withSigs([sigA, wrongCtx])), Exit.QUORUM, 'a signature under another context does not count');
  const flipped = Buffer.from(sigB);
  flipped[flipped.length - 70] ^= 1;
  assert.equal(await q(withSigs([sigA, flipped])), Exit.QUORUM);
  assert.equal(await q(withSigs([sigA, Buffer.from('junk')])), Exit.QUORUM);
  // order and extra junk do not matter once k distinct roots signed
  assert.equal(await q(withSigs([Buffer.from('junk'), sigB, sigD, sigA])), Exit.OK);
  // tooling refuses to produce duplicates; merge unions distinct roots
  assert.throws(() => cosign(withSigs([sigA]), rootA), /already signed/);
  const merged = mergeBundles([withSigs([sigA]), withSigs([sigB]), withSigs([sigA])]);
  assert.equal(parseBundle(merged, BundleType.ReleaseKey).signatures.length, 2);
  assert.equal(await q(merged), Exit.OK);
});

test('root-set change: 1 of the old set refused, 2 of the old set accepted, version must be +1', async () => {
  const r = await release1();
  const set2 = encodeRootSet({ version: 2, k: 2, roots: [rootB.publicKey, rootC.publicKey, rootD.publicKey] });
  const upd = signRootSetUpdate(set2, [rootA, rootB]);
  const updParts = parseBundle(upd, BundleType.RootSet);
  const upd1 = encodeBundle({ ...updParts, signatures: [updParts.signatures[0]] });
  // a statement signed by B and D: enough under set 2, only one root under set 1
  const sigD = uv.sign(rootD, KEY_CONTEXT, certParts.statement);
  const certBD = withSigs([sigB, sigD]);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: certBD }))).exit, Exit.QUORUM);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: certBD, rootUpdates: [upd1] }))).exit, Exit.QUORUM);
  const dupUpd = encodeBundle({ ...updParts, signatures: [updParts.signatures[0], updParts.signatures[0]] });
  assert.equal((await verifyRelease(args(r, freshState(), { cert: certBD, rootUpdates: [dupUpd] }))).exit, Exit.QUORUM);
  // B (old) + D (only in the new set) = 1 of the old set
  const byNew = parseBundle(signRootSetUpdate(set2, [rootD]), BundleType.RootSet);
  const mixed = encodeBundle({ ...updParts, signatures: [updParts.signatures[1], byNew.signatures[0]] });
  assert.equal((await verifyRelease(args(r, freshState(), { cert: certBD, rootUpdates: [mixed] }))).exit, Exit.QUORUM);
  const state = freshState();
  let res = await verifyRelease(args(r, state, { cert: certBD, rootUpdates: [upd] }));
  assert.equal(res.exit, Exit.OK, res.message);
  assert.equal(JSON.parse(readFileSync(state, 'utf8')).rootSetVersion, 2);
  // A was removed in set 2: the A+B statement now has only one root
  assert.equal((await verifyRelease(args(r, freshState(), { rootUpdates: [upd] }))).exit, Exit.QUORUM);
  // once set 2 was seen, verifying against set 1 alone is a root-set rollback
  const r2 = await release1({ sequence: 2 });
  res = await verifyRelease(args(r2, state));
  assert.equal(res.exit, Exit.KEY_ROLLBACK, res.message);
  // pre-audit 2026-12-29 (release F1): a different set under the SAME version 2, signed by the same two old
  // roots (equivocation), is a fork; the state pins the digest of the set it saw
  const fork2 = encodeRootSet({ version: 2, k: 2, roots: [rootA.publicKey, rootB.publicKey, rootD.publicKey] });
  const forkUpd = signRootSetUpdate(fork2, [rootA, rootB]);
  assert.equal((await verifyRelease(args(r2, freshState(), { rootUpdates: [forkUpd] }))).exit, Exit.OK, 'fork alone is well-formed');
  const seen = JSON.parse(readFileSync(state, 'utf8'));
  assert.equal(seen.rootSetSha256, createHash('sha256').update(set2).digest('hex'));
  res = await verifyRelease(args(r2, state, { rootUpdates: [forkUpd] }));
  assert.equal(res.exit, Exit.KEY_ROLLBACK, res.message);
  // an older state file without rootSetSha256 adopts the digest on first use, then pins it
  const legacy = freshState();
  const { rootSetSha256: _drop, ...old } = seen;
  writeFileSync(legacy, `${JSON.stringify(old, null, 2)}\n`);
  res = await verifyRelease(args(r2, legacy, { cert: certBD, rootUpdates: [upd] }));
  assert.equal(res.exit, Exit.OK, res.message);
  assert.equal(JSON.parse(readFileSync(legacy, 'utf8')).rootSetSha256, seen.rootSetSha256);
  // version jumps and repeats are malformed chains
  const set3 = encodeRootSet({ version: 3, k: 2, roots: [rootA.publicKey, rootB.publicKey, rootC.publicKey] });
  assert.equal((await verifyRelease(args(r, freshState(), { rootUpdates: [signRootSetUpdate(set3, [rootA, rootB])] }))).exit, Exit.CHAIN);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: certBD, rootUpdates: [upd, upd] }))).exit, Exit.CHAIN);
  // the update context is fixed: release-key signatures over the set bytes do not count
  const wrongCtx = encodeBundle({ ...updParts, signatures: [uv.sign(rootA, KEY_CONTEXT, set2), uv.sign(rootB, KEY_CONTEXT, set2)] });
  assert.equal((await verifyRelease(args(r, freshState(), { cert: certBD, rootUpdates: [wrongCtx] }))).exit, Exit.QUORUM);
});

test('a single-root set (k = 1, n = 1) still works (LAB only)', async () => {
  const r = await release1();
  const lab = encodeRootSet({ version: 1, k: 1, roots: [rootA.publicKey] });
  assert.equal((await verifyRelease(args(r, freshState(), { rootSet: lab, cert: withSigs([sigA]) }))).exit, Exit.OK);
  assert.equal((await verifyRelease(args(r, freshState(), { rootSet: lab, cert: withSigs([sigB]) }))).exit, Exit.QUORUM);
});

test('minimum quorum: a verifier can refuse root sets with a smaller k (CLI default 2)', async () => {
  const r = await release1();
  const lab = encodeRootSet({ version: 1, k: 1, roots: [rootA.publicKey] });
  const single = await verifyRelease(args(r, freshState(), { rootSet: lab, cert: withSigs([sigA]), minQuorum: 2 }));
  assert.equal(single.exit, Exit.QUORUM);
  assert.match(single.message, /needs only 1 of 1 roots; this verifier requires at least 2/);
  assert.equal((await verifyRelease(args(r, freshState(), { minQuorum: 2 }))).exit, Exit.OK, '2 of 3 meets 2');
  assert.equal((await verifyRelease(args(r, freshState(), { minQuorum: 3 }))).exit, Exit.QUORUM, '2 of 3 does not meet 3');
  for (const bad of [0, -1, 1.5, Number.NaN]) assert.equal((await verifyRelease(args(r, freshState(), { minQuorum: bad }))).exit, Exit.USAGE);
  // a root-set update that lowers k to 1 (signed by the old quorum) is refused by a min-quorum-2 verifier
  const lowered = encodeRootSet({ version: 2, k: 1, roots: [rootA.publicKey] });
  const upd = signRootSetUpdate(lowered, [rootA, rootB]);
  const viaUpdate = await verifyRelease(args(r, freshState(), { rootUpdates: [upd], cert: withSigs([sigA]), minQuorum: 2 }));
  assert.equal(viaUpdate.exit, Exit.QUORUM);
});

test('malformed root sets and statements are refused (exit 3)', async () => {
  const r = await release1();
  const s = JSON.parse(set1.toString());
  const bad = [
    Buffer.from(JSON.stringify(s, null, 1)),
    Buffer.from(JSON.stringify({ ...s, k: 4 })),
    Buffer.from(JSON.stringify({ ...s, k: 0 })),
    Buffer.from(JSON.stringify({ ...s, roots: [s.roots[1], s.roots[0], s.roots[2]] })),
    Buffer.from(JSON.stringify({ ...s, roots: [s.roots[0], s.roots[0], s.roots[1]] })),
    Buffer.from(JSON.stringify({ ...s, roots: [] })),
    Buffer.from(JSON.stringify({ version: 1, format: s.format, k: 2, roots: s.roots })),
    Buffer.from(set1.toString().replace('"version":1', '"version":1.0')),
    Buffer.from(JSON.stringify({ ...s, roots: [...s.roots, uv.encodePublicKey(release.publicKey).toString('hex')] })),
    Buffer.from('not json'),
  ];
  for (const b of bad) assert.equal((await verifyRelease(args(r, freshState(), { rootSet: b }))).exit, Exit.CHAIN, b.toString().slice(0, 60));
  assert.equal((await verifyRelease(args(r, freshState(), { cert: Buffer.alloc(0) }))).exit, Exit.CHAIN);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: Buffer.concat([cert, Buffer.from([0])]) }))).exit, Exit.CHAIN);
  assert.equal((await verifyRelease(args(r, freshState(), { cert: encodeBundle({ ...certParts, pop: Buffer.alloc(0) }) }))).exit, Exit.CHAIN);
  const otherPop = parseBundle(requestReleaseKey({ release: generateRole('release'), issuedAtMs: t0 }), BundleType.ReleaseKey).pop;
  assert.equal((await verifyRelease(args(r, freshState(), { cert: encodeBundle({ ...certParts, pop: otherPop }) }))).exit, Exit.CHAIN);
  // a root-set update where a release-key statement is expected
  assert.equal((await verifyRelease(args(r, freshState(), { cert: encodeBundle({ ...certParts, type: BundleType.RootSet }) }))).exit, Exit.CHAIN);
});

test('non-canonical or malformed manifests are refused even when validly signed', async () => {
  const r = await release1();
  const pretty = Buffer.from(JSON.stringify(r.m, null, 1));
  const reordered = Buffer.from(JSON.stringify({ version: r.m.version, product: r.m.product, channel: r.m.channel, files: r.m.files, createdAt: r.m.createdAt, sequence: r.m.sequence }));
  const withNl = Buffer.concat([r.manifest, Buffer.from('\n')]);
  const dupKey = Buffer.from(r.manifest.toString().replace('{"product":"uv-browser",', '{"product":"x","product":"uv-browser",'));
  const evil: Manifest = { ...r.m, files: [{ ...r.m.files[0], path: '../outside.txt' }] };
  const evilBytes = Buffer.from(JSON.stringify(evil));
  const date = (d: string) => Buffer.from(r.manifest.toString().replace('2027-01-01T00:00:00.000Z', d));
  const seqExp = Buffer.from(r.manifest.toString().replace('"sequence":1}', '"sequence":1e0}'));
  for (const bad of [pretty, reordered, withNl, dupKey, evilBytes, date('2027-02-30T00:00:00.000Z'), date('2027-13-01T00:00:00.000Z'),
    date('2027-01-01T24:00:00.000Z'), seqExp]) {
    const res = await verifyRelease(args({ dir: r.dir, manifest: bad, signature: signManifest(release, bad) }, freshState()));
    assert.equal(res.exit, Exit.MALFORMED, `${res.message}: ${bad.toString().slice(0, 40)}`);
  }
  assert.throws(() => canonicalManifest(evil), /file path segment/);
  assert.throws(() => canonicalManifest({ ...r.m, files: [r.m.files[1], r.m.files[0]] }), /sorted/);
  assert.throws(() => canonicalManifest({ ...r.m, files: [{ ...r.m.files[0], path: 'A.txt' }, { ...r.m.files[0], path: 'a.txt' }] }), /duplicate path/);
  assert.throws(() => canonicalManifest({ ...r.m, sequence: 0 }), /sequence/);
});

test('tampered files are refused (content, size, missing)', async () => {
  const r = await release1();
  const exe = join(r.dir, 'uv-browser-setup.exe');
  const orig = readFileSync(exe);
  const flipped = Buffer.from(orig);
  flipped[12_345] ^= 1;
  writeFileSync(exe, flipped);
  let res = await verifyRelease(args(r, freshState()));
  assert.equal(res.exit, Exit.FILE, res.message);
  assert.match(res.message, /hash differs/);
  writeFileSync(exe, Buffer.concat([orig, Buffer.from([0])]));
  res = await verifyRelease(args(r, freshState()));
  assert.equal(res.exit, Exit.FILE);
  rmSync(exe);
  const state = freshState();
  res = await verifyRelease(args(r, state));
  assert.equal(res.exit, Exit.FILE);
  assert.match(res.message, /missing/);
  assert.throws(() => readFileSync(state), /ENOENT/, 'a refused release must not advance the state');
});

test('tampered manifest and tampered signature are refused', async () => {
  const r = await release1();
  const m2 = Buffer.from(r.manifest.toString().replace('"version":"1.4.0"', '"version":"1.4.1"'));
  let res = await verifyRelease(args({ ...r, manifest: m2 }, freshState()));
  assert.equal(res.exit, Exit.SIGNATURE);
  for (const at of [40, 2000, r.signature.length - 1]) {
    const s = Buffer.from(r.signature);
    s[at] ^= 0x80;
    res = await verifyRelease(args({ ...r, signature: s }, freshState()));
    assert.equal(res.exit, Exit.SIGNATURE, `byte ${at}`);
  }
  res = await verifyRelease(args({ ...r, signature: r.signature.subarray(0, 100) }, freshState()));
  assert.equal(res.exit, Exit.SIGNATURE);
  // valid signature under another context (e.g. a token signer) does not verify as a manifest
  res = await verifyRelease(args({ ...r, signature: uv.sign(release, 'uv-release/other', r.manifest) }, freshState()));
  assert.equal(res.exit, Exit.SIGNATURE);
  // a key the roots never certified
  const rogue = generateRole('release');
  res = await verifyRelease(args({ ...r, signature: signManifest(rogue, r.manifest) }, freshState()));
  assert.equal(res.exit, Exit.SIGNATURE);
});

test('rollback (lower sequence), replay (same sequence, other content) and not-newer are refused', async () => {
  const state = freshState();
  const r5 = await release1({ sequence: 5, version: '1.5.0' });
  assert.equal((await verifyRelease(args(r5, state))).exit, Exit.OK);
  const r4 = await release1({ sequence: 4, version: '1.4.9' });
  assert.equal((await verifyRelease(args(r4, state))).exit, Exit.ROLLBACK);
  const r5b = await release1({ sequence: 5, version: '1.5.0-evil' });
  assert.equal((await verifyRelease(args(r5b, state))).exit, Exit.REPLAY);
  assert.equal((await verifyRelease(args(r5, state))).exit, Exit.NOT_NEWER);
  const r6 = await release1({ sequence: 6, version: '1.6.0' });
  assert.equal((await verifyRelease(args(r6, state))).exit, Exit.OK);
  assert.equal((await verifyRelease(args(r5, state))).exit, Exit.ROLLBACK);
  // freshness: a release older than --max-age-days, or dated in the future
  const old = await verifyRelease(args(r6, freshState(), { maxAgeDays: 0.5 }));
  assert.equal(old.exit, Exit.STALE);
  assert.equal((await verifyRelease(args(r6, freshState(), { nowMs: Date.parse('2026-12-01T00:00:00.000Z') }))).exit, Exit.STALE);
  assert.equal((await verifyRelease(args(r6, freshState(), { maxAgeDays: Number.NaN }))).exit, Exit.USAGE);
  // a corrupt state file fails closed instead of resetting to "nothing seen"
  for (const bad of ['{"format":"uv-release-state/1"', '[]', '{"format":"uv-release-state/1","certIssuedAtMs":"0","channels":[]}',
    '{"format":"uv-release-state/1","certIssuedAtMs":"0","rootSetVersion":-1,"channels":{}}']) {
    writeFileSync(state, bad);
    assert.equal((await verifyRelease(args(r6, state))).exit, Exit.USAGE, bad);
  }
  // a preview.8 state file (no rootSetVersion) is read as version 0
  writeFileSync(state, '{"format":"uv-release-state/1","certIssuedAtMs":"0","channels":{}}');
  assert.equal((await verifyRelease(args(r6, state))).exit, Exit.OK);
});

test('an older release-key statement is refused once a newer one was seen (revoked key replay)', async () => {
  const release2 = generateRole('release');
  const cert2 = certifyReleaseKey({ roots: [rootB, rootC], release: release2, previous: release.publicKey, issuedAtMs: t0 + 1000, reason: 'compromise' });
  const state = freshState();
  const r = await release1({ sequence: 1 });
  const m2 = canonicalManifest({ ...r.m, sequence: 2 });
  assert.equal((await verifyRelease(args({ dir: r.dir, manifest: m2, signature: signManifest(release2, m2) }, state, { cert: cert2 }))).exit, Exit.OK);
  const m3 = canonicalManifest({ ...r.m, sequence: 3 });
  const res = await verifyRelease(args({ dir: r.dir, manifest: m3, signature: signManifest(release, m3) }, state));
  assert.equal(res.exit, Exit.KEY_ROLLBACK, res.message);
});

test('product and channel mix-ups are refused; sequences are per product and channel', async () => {
  const state = freshState();
  const beta = await release1({ channel: 'beta', sequence: 9 });
  assert.equal((await verifyRelease(args(beta, state))).exit, Exit.MISMATCH);
  const cli = await release1({ product: 'uv-cli', sequence: 9 });
  assert.equal((await verifyRelease(args(cli, state))).exit, Exit.MISMATCH);
  assert.equal((await verifyRelease(args(beta, state, { channel: 'beta' }))).exit, Exit.OK);
  // sequence 1 on stable is still accepted: beta's 9 does not count for stable
  assert.equal((await verifyRelease(args(await release1({ sequence: 1 }), state))).exit, Exit.OK);
});

test('CLI: keygen, rootset, certify + co-sign + merge (2 of 3), sign, verify exit codes', () => {
  const d = join(work, 'cli');
  mkdirSync(d);
  const pass = join(d, 'pass.txt');
  writeFileSync(pass, 'correct horse battery staple\n');
  const run = (...a: string[]) => spawnSync(process.execPath, [TOOL.pathname.replace(/^\/([A-Za-z]:)/, '$1'), ...a], { encoding: 'utf8' });
  const ok = (r: ReturnType<typeof run>) => assert.equal(r.status, 0, r.stderr);
  // own fake work tree, so the check does not depend on the suite running from a git checkout (CI from a git archive)
  const repo = join(work, 'fake-repo');
  mkdirSync(join(repo, '.git'), { recursive: true });
  assert.throws(() => refuseInsideGitWorkTree(join(repo, 'keys', 'root.uvpqkey')), /git work tree/);
  assert.doesNotThrow(() => refuseInsideGitWorkTree(join(d, 'root.uvpqkey')), 'outside a work tree is allowed');
  for (const role of ['r1', 'r2', 'r3']) ok(run('keygen', '--role', 'root', '--out', join(d, role), '--passphrase-file', pass));
  ok(run('keygen', '--role', 'release', '--out', join(d, 'release'), '--passphrase-file', pass));
  const blob = readFileSync(join(d, 'release.uvpqkey'));
  assert.equal(blob[5], uv.Kind.ProtectedSecretKey);
  assert.equal(blob[8], uv.ProtectMethod.Argon2id);
  assert.equal(run('keygen', '--role', 'root', '--out', join(d, 'weak'), '--passphrase-env', 'UVPQ_TEST_UNSET_VAR').status, Exit.USAGE);
  ok(run('rootset', '--version', '1', '--k', '2', '--root', join(d, 'r1.pk'), '--root', join(d, 'r2.pk'), '--root', join(d, 'r3.pk'), '--out', join(d, 'roots.json')));
  // the release-key holder makes the statement; two custodians co-sign separate copies; merge
  ok(run('certify', '--release-key', join(d, 'release.uvpqkey'), '--passphrase-file', pass, '--out', join(d, 'req.uvpqrk')));
  ok(run('certify', '--in', join(d, 'req.uvpqrk'), '--root-key', join(d, 'r1.uvpqkey'), '--root-passphrase-file', pass, '--out', join(d, 'by1.uvpqrk')));
  ok(run('certify', '--in', join(d, 'req.uvpqrk'), '--root-key', join(d, 'r3.uvpqkey'), '--root-passphrase-file', pass, '--out', join(d, 'by3.uvpqrk')));
  assert.equal(run('certify', '--in', join(d, 'by1.uvpqrk'), '--root-key', join(d, 'r1.uvpqkey'), '--root-passphrase-file', pass, '--out', join(d, 'dup.uvpqrk')).status, Exit.USAGE);
  ok(run('merge', '--in', join(d, 'by1.uvpqrk'), '--in', join(d, 'by3.uvpqrk'), '--out', join(d, 'release-key.uvpqrk')));
  const dir = join(d, 'dist');
  mkdirSync(join(dir, 'bin'), { recursive: true });
  writeFileSync(join(dir, 'bin', 'uv'), 'binary');
  const sign = (certFile: string, out: string) => run('sign', '--key', join(d, 'release.uvpqkey'), '--passphrase-file', pass, '--roots', join(d, 'roots.json'),
    '--cert', join(d, certFile), '--product', 'uv-cli', '--version', '2.0.0', '--channel', 'stable', '--sequence', '3', '--dir', dir, '--out', join(d, out));
  assert.equal(sign('by1.uvpqrk', 'one.json').status, Exit.QUORUM, 'sign refuses a statement without quorum');
  ok(sign('release-key.uvpqrk', 'release.json'));
  writeFileSync(join(d, 'baseline.json'), BASELINE); // Lab R8-13: the stored signed revocation state
  const verifyRev = (rev: string, certFile: string, ...extra: string[]) => run('verify', '--roots', join(d, 'roots.json'), '--cert', join(d, certFile),
    '--manifest', join(d, 'release.json'), '--dir', dir, '--state', join(d, 'state.json'), '--product', 'uv-cli', '--channel', 'stable', '--revocation', rev, ...extra);
  const verify = (certFile: string, ...extra: string[]) => verifyRev(join(d, 'baseline.json'), certFile, ...extra);
  assert.equal(verifyRev('none', 'release-key.uvpqrk').status, Exit.CHAIN, 'R8-13: no revocation state refuses');
  assert.equal(verify('by1.uvpqrk').status, Exit.QUORUM);
  let v = verify('release-key.uvpqrk');
  assert.equal(v.status, Exit.OK, v.stderr);
  assert.equal(verify('release-key.uvpqrk').status, Exit.NOT_NEWER);
  assert.equal(verify('release-key.uvpqrk', '--min-quorum', '3').status, Exit.QUORUM, '2-of-3 set below --min-quorum 3');
  assert.equal(verify('release-key.uvpqrk', '--min-quorum', '0').status, Exit.USAGE);
  rmSync(join(d, 'state.json'));
  assert.equal(verify('release-key.uvpqrk', '--max-age-days', 'soon').status, Exit.USAGE);
  writeFileSync(join(dir, 'bin', 'uv'), 'binarY');
  v = verify('release-key.uvpqrk');
  assert.equal(v.status, Exit.FILE);
  assert.equal(run('verify', '--roots', join(d, 'release.pk')).status, Exit.USAGE);
});
