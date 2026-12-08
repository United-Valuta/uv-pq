// Release and update signing (tools/release-sign.ts, migration-plan item 2.1): root -> release-key
// chain, manifest signature, file hashes, anti-rollback state, product/channel binding, exit codes.
// Generated throwaway keys only; signing for real releases happens offline.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as uv from '../src/index.ts';
import {
  Exit, buildManifest, canonicalManifest, certifyReleaseKey, generateRole, parseManifest, refuseInsideGitWorkTree,
  signManifest, verifyRelease,
} from '../tools/release-sign.ts';
import type { Manifest, VerifyArgs } from '../tools/release-sign.ts';

const TOOL = new URL('../tools/release-sign.ts', import.meta.url);
const work = mkdtempSync(join(tmpdir(), 'uvpq-release-'));
test.after(() => rmSync(work, { recursive: true, force: true }));

// One offline root (0x0104), one release key (0x0102), one statement: SLH-DSA-256s signing is slow.
const root = generateRole('root');
const release = generateRole('release');
const t0 = 1_800_000_000_000n;
const cert = certifyReleaseKey({ root, release, issuedAtMs: t0 });
const rootPk = uv.encodePublicKey(root.publicKey);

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
function args(r: { dir: string; manifest: Buffer; signature: Buffer }, statePath: string, over: Partial<VerifyArgs> = {}): VerifyArgs {
  return { root: rootPk, cert, manifest: r.manifest, signature: r.signature, dir: r.dir, statePath, product: 'uv-browser', channel: 'stable', nowMs: NOW, ...over };
}

test('round trip: canonical manifest, chain, signature, hashes, state advances', async (t) => {
  const r = await release1();
  const state = freshState();
  const res = await verifyRelease(args(r, state));
  assert.equal(res.exit, Exit.OK, res.message);
  assert.deepEqual(parseManifest(r.manifest), r.m);
  assert.deepEqual(r.m.files.map((f) => f.path), ['docs/README.txt', 'uv-browser-setup.exe']);
  assert.equal(r.m.files[1].size, 70_000);
  assert.match(r.manifest.toString('utf8'), /^\{"product":"uv-browser","version":"1.4.0","channel":"stable","files":\[\{"path":"docs\/README.txt","size":5,"sha256":"[0-9a-f]{64}","sha3_512":"[0-9a-f]{128}"\}/);
  assert.equal(uv.parseSignature(r.signature).suite, uv.SigSuite.MLDSA87_ED25519);
  assert.equal(uv.parseSignature(r.signature).context, 'uv-release/manifest');
  const s = JSON.parse(readFileSync(state, 'utf8'));
  assert.equal(s.channels['uv-browser/stable'].sequence, 1);
  assert.equal(s.certIssuedAtMs, t0.toString());
  t.diagnostic(`sizes: manifest(2 files) ${r.manifest.length} B, signature ${r.signature.length} B, root->release statement ${cert.length} B, root pk ${rootPk.length} B`);
});

test('non-canonical or malformed manifests are refused even when validly signed', async () => {
  const r = await release1();
  const pretty = Buffer.from(JSON.stringify(r.m, null, 1));
  const reordered = Buffer.from(JSON.stringify({ version: r.m.version, product: r.m.product, channel: r.m.channel, files: r.m.files, createdAt: r.m.createdAt, sequence: r.m.sequence }));
  const withNl = Buffer.concat([r.manifest, Buffer.from('\n')]);
  const dupKey = Buffer.from(r.manifest.toString().replace('{"product":"uv-browser",', '{"product":"x","product":"uv-browser",'));
  const evil: Manifest = { ...r.m, files: [{ ...r.m.files[0], path: '../outside.txt' }] };
  const evilBytes = Buffer.from(JSON.stringify(evil));
  for (const bad of [pretty, reordered, withNl, dupKey, evilBytes]) {
    const res = await verifyRelease(args({ dir: r.dir, manifest: bad, signature: signManifest(release, bad) }, freshState()));
    assert.equal(res.exit, Exit.MALFORMED, res.message);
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
  // a key the root never certified
  const rogue = generateRole('release');
  res = await verifyRelease(args({ ...r, signature: signManifest(rogue, r.manifest) }, freshState()));
  assert.equal(res.exit, Exit.SIGNATURE);
});

const otherRoot = generateRole('root');
const rogueRelease = generateRole('release');
const rogueCert = certifyReleaseKey({ root: otherRoot, release: rogueRelease, issuedAtMs: t0 });

test('a wrong pinned root is refused', async () => {
  const r = await release1();
  let res = await verifyRelease(args(r, freshState(), { root: uv.encodePublicKey(otherRoot.publicKey) }));
  assert.equal(res.exit, Exit.CHAIN, res.message);
  // a root of the wrong suite is refused before anything else
  res = await verifyRelease(args(r, freshState(), { root: uv.encodePublicKey(release.publicKey) }));
  assert.equal(res.exit, Exit.CHAIN);
  res = await verifyRelease(args(r, freshState(), { root: Buffer.from('not a key') }));
  assert.equal(res.exit, Exit.CHAIN);
});

/** Offsets in a rotation statement: header(8) | bytes old | bytes new | u64 | u64 | u8 | bytes authSig | bytes pop. */
function authSigRange(stmt: Buffer): [number, number] {
  let off = 8;
  off += 4 + stmt.readUInt32BE(off);
  off += 4 + stmt.readUInt32BE(off);
  off += 17;
  return [off, off + 4 + stmt.readUInt32BE(off)];
}

test('an unsigned or wrongly signed rotation statement is refused', async () => {
  const r = await release1();
  const [a, b] = authSigRange(cert);
  const unsigned = Buffer.concat([cert.subarray(0, a), Buffer.alloc(4), cert.subarray(b)]);
  let res = await verifyRelease(args(r, freshState(), { cert: unsigned }));
  assert.equal(res.exit, Exit.CHAIN, res.message);
  const corrupted = Buffer.from(cert);
  corrupted[a + 4 + 100] ^= 1;
  res = await verifyRelease(args(r, freshState(), { cert: corrupted }));
  assert.equal(res.exit, Exit.CHAIN);
  // signed by another root, for a key that really did sign the manifest
  const signedByRogue = { ...r, signature: signManifest(rogueRelease, r.manifest) };
  res = await verifyRelease(args(signedByRogue, freshState(), { cert: rogueCert }));
  assert.equal(res.exit, Exit.CHAIN);
  // without proof of possession (pop removed)
  const noPop = Buffer.concat([cert.subarray(0, b), Buffer.alloc(4)]);
  res = await verifyRelease(args(r, freshState(), { cert: noPop }));
  assert.equal(res.exit, Exit.CHAIN);
  res = await verifyRelease(args(r, freshState(), { cert: Buffer.alloc(0) }));
  assert.equal(res.exit, Exit.CHAIN);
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
  // a corrupt state file fails closed instead of resetting to "nothing seen"
  writeFileSync(state, '{"format":"uv-release-state/1"');
  assert.equal((await verifyRelease(args(r6, state))).exit, Exit.USAGE);
});

test('an older release-key statement is refused once a newer one was seen (revoked key replay)', async () => {
  const release2 = generateRole('release');
  const cert2 = certifyReleaseKey({ root, release: release2, previous: release.publicKey, issuedAtMs: t0 + 1000n, reason: uv.RotationReason.Compromise });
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

test('CLI: keygen (Argon2id-protected, never in a git work tree), certify, sign, verify exit codes', () => {
  const d = join(work, 'cli');
  mkdirSync(d);
  const pass = join(d, 'pass.txt');
  writeFileSync(pass, 'correct horse battery staple\n');
  const run = (...a: string[]) => spawnSync(process.execPath, [TOOL.pathname.replace(/^\/([A-Za-z]:)/, '$1'), ...a], { encoding: 'utf8' });
  assert.throws(() => refuseInsideGitWorkTree(new URL('../package.json', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), /git work tree/);
  for (const role of ['root', 'release']) {
    const k = run('keygen', '--role', role, '--out', join(d, role), '--passphrase-file', pass);
    assert.equal(k.status, 0, k.stderr);
  }
  const blob = readFileSync(join(d, 'release.uvpqkey'));
  assert.equal(blob[5], uv.Kind.ProtectedSecretKey);
  assert.equal(blob[8], uv.ProtectMethod.Argon2id);
  assert.equal(run('keygen', '--role', 'root', '--out', join(d, 'weak'), '--passphrase-env', 'UVPQ_TEST_UNSET_VAR').status, Exit.USAGE);
  const c = run('certify', '--root-key', join(d, 'root.uvpqkey'), '--root-passphrase-file', pass, '--release-key', join(d, 'release.uvpqkey'),
    '--passphrase-file', pass, '--out', join(d, 'release.uvpqrot'));
  assert.equal(c.status, 0, c.stderr);
  const dir = join(d, 'dist');
  mkdirSync(join(dir, 'bin'), { recursive: true });
  writeFileSync(join(dir, 'bin', 'uv'), 'binary');
  const s = run('sign', '--key', join(d, 'release.uvpqkey'), '--passphrase-file', pass, '--root', join(d, 'root.pk'), '--cert', join(d, 'release.uvpqrot'),
    '--product', 'uv-cli', '--version', '2.0.0', '--channel', 'stable', '--sequence', '3', '--dir', dir, '--out', join(d, 'release.json'));
  assert.equal(s.status, 0, s.stderr);
  const verify = (...extra: string[]) => run('verify', '--root', join(d, 'root.pk'), '--cert', join(d, 'release.uvpqrot'), '--manifest', join(d, 'release.json'),
    '--dir', dir, '--state', join(d, 'state.json'), '--product', 'uv-cli', '--channel', 'stable', ...extra);
  let v = verify();
  assert.equal(v.status, Exit.OK, v.stderr);
  assert.equal(verify().status, Exit.NOT_NEWER);
  rmSync(join(d, 'state.json'));
  writeFileSync(join(dir, 'bin', 'uv'), 'binarY');
  v = verify();
  assert.equal(v.status, Exit.FILE);
  assert.equal(run('verify', '--root', join(d, 'release.pk')).status, Exit.USAGE);
});
