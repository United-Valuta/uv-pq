// Cross-language check of release verification: the TS tool (release-sign.ts) makes throwaway keys, a 2-of-3
// root set, a co-signed release-key statement, a root-set update and signed manifests through its command line;
// then every case is verified by BOTH `release-sign.ts verify` and the native Rust verifier with identical
// arguments and identical starting state. Exit codes must equal the expected code in both, and the resulting state
// files must be byte-identical.
//   node tools/release-crosscheck.ts <path to rust/target/release/examples/release_verify>
// Throwaway keys in a temporary directory only (outside any git work tree); nothing is kept.
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BundleType, Exit, encodeBundle, parseBundle } from './release-sign.ts';
import { encodeRevocation } from './suite-revocation.ts';

const rust = process.argv[2];
if (!rust || !existsSync(rust)) {
  console.error('usage: node tools/release-crosscheck.ts <release_verify binary>');
  process.exit(1);
}
const TOOL = fileURLToPath(new URL('./release-sign.ts', import.meta.url));
const w = mkdtempSync(join(tmpdir(), 'uvpq-xcheck-'));
const env = { ...process.env, UVPQ_XCHECK_PASS: randomBytes(18).toString('base64') };
const p = (...a: string[]) => join(w, ...a);

function tool(...a: string[]): void {
  const r = spawnSync(process.execPath, [TOOL, ...a], { encoding: 'utf8', env });
  if (r.status !== 0) throw new Error(`release-sign.ts ${a[0]} failed (${r.status}): ${r.stderr}`);
  process.stdout.write(`  ${a[0]}: ${r.stdout.trim()}\n`);
}
const pass = ['--passphrase-env', 'UVPQ_XCHECK_PASS'];
const rootPass = ['--root-passphrase-env', 'UVPQ_XCHECK_PASS'];

let failures = 0;
try {
  console.log('fixtures (TS command line):');
  for (const r of ['r1', 'r2', 'r3', 'r4']) tool('keygen', '--role', 'root', '--out', p(r), ...pass);
  tool('keygen', '--role', 'release', '--out', p('rel'), ...pass);
  tool('rootset', '--version', '1', '--k', '2', '--root', p('r1.pk'), '--root', p('r2.pk'), '--root', p('r3.pk'), '--out', p('roots.json'));
  tool('rootset', '--version', '1', '--k', '1', '--root', p('r4.pk'), '--out', p('wrong-roots.json'));
  tool('rootset', '--version', '1', '--k', '1', '--root', p('r1.pk'), '--out', p('lab-roots.json'));
  tool('rootset', '--version', '2', '--k', '2', '--root', p('r2.pk'), '--root', p('r3.pk'), '--root', p('r4.pk'), '--out', p('roots-v2.json'));
  tool('rootset-update', '--set', p('roots-v2.json'), '--out', p('upd-req.uvpqrs'));
  tool('certify', '--in', p('upd-req.uvpqrs'), '--root-key', p('r1.uvpqkey'), ...rootPass, '--out', p('upd-1.uvpqrs'));
  tool('certify', '--in', p('upd-req.uvpqrs'), '--root-key', p('r2.uvpqkey'), ...rootPass, '--out', p('upd-2.uvpqrs'));
  tool('merge', '--in', p('upd-1.uvpqrs'), '--in', p('upd-2.uvpqrs'), '--out', p('upd-12.uvpqrs'));
  tool('certify', '--release-key', p('rel.uvpqkey'), ...pass, '--out', p('req.uvpqrk'));
  for (const r of ['r1', 'r2', 'r4']) tool('certify', '--in', p('req.uvpqrk'), '--root-key', p(`${r}.uvpqkey`), ...rootPass, '--out', p(`c-${r}.uvpqrk`));
  tool('merge', '--in', p('c-r1.uvpqrk'), '--in', p('c-r2.uvpqrk'), '--out', p('cert-12.uvpqrk'));
  tool('merge', '--in', p('c-r1.uvpqrk'), '--in', p('c-r4.uvpqrk'), '--out', p('cert-14.uvpqrk'));
  tool('merge', '--in', p('c-r2.uvpqrk'), '--in', p('c-r4.uvpqrk'), '--out', p('cert-24.uvpqrk'));
  // Lab R8 item 3: a format /2 root set with a reserve root suite (0x0102: x1, x2, k 2), and the same release key
  // certified by the two reserve roots.
  for (const x of ['x1', 'x2']) tool('keygen', '--role', 'reserve-root', '--out', p(x), ...pass);
  tool('rootset', '--version', '1', '--k', '2', '--root', p('r1.pk'), '--root', p('r2.pk'), '--root', p('r3.pk'),
    '--reserve-k', '2', '--reserve-root', p('x1.pk'), '--reserve-root', p('x2.pk'), '--out', p('roots-reserve.json'));
  for (const x of ['x1', 'x2']) tool('certify', '--in', p('req.uvpqrk'), '--root-key', p(`${x}.uvpqkey`), ...rootPass, '--out', p(`c-${x}.uvpqrk`));
  tool('merge', '--in', p('c-x1.uvpqrk'), '--in', p('c-x2.uvpqrk'), '--out', p('cert-x12.uvpqrk'));
  // a duplicate root signature cannot be made with the tool (it refuses); build it from the bundle
  const c1 = parseBundle(readFileSync(p('c-r1.uvpqrk')), BundleType.ReleaseKey);
  writeFileSync(p('cert-11.uvpqrk'), encodeBundle({ ...c1, signatures: [c1.signatures[0], c1.signatures[0]] }));
  const u1 = parseBundle(readFileSync(p('upd-1.uvpqrs')), BundleType.RootSet);
  writeFileSync(p('upd-11.uvpqrs'), encodeBundle({ ...u1, signatures: [u1.signatures[0], u1.signatures[0]] }));
  writeFileSync(p('roots-pretty.json'), JSON.stringify(JSON.parse(readFileSync(p('roots.json'), 'utf8')), null, 2));

  mkdirSync(p('dist', 'docs'), { recursive: true });
  writeFileSync(p('dist', 'uv-setup.exe'), randomBytes(300_000));
  writeFileSync(p('dist', 'docs', 'README.txt'), 'United Valuta release crosscheck\n');
  const sign = (out: string, seq: number, version: string, product = 'uv-browser', extra: string[] = ['--cert', p('cert-12.uvpqrk')]) =>
    tool('sign', '--key', p('rel.uvpqkey'), ...pass, '--roots', p('roots.json'), ...extra, '--product', product, '--version', version,
      '--channel', 'stable', '--sequence', String(seq), '--dir', p('dist'), '--out', p(out));
  sign('m5.json', 5, '1.5.0');
  sign('m4.json', 4, '1.4.0');
  sign('m5b.json', 5, '1.5.0-other');
  sign('mcli.json', 5, '1.5.0', 'uv-cli');
  sign('m6.json', 6, '1.6.0', 'uv-browser', ['--root-update', p('upd-12.uvpqrs'), '--cert', p('cert-24.uvpqrk')]);
  const m5 = readFileSync(p('m5.json'));
  writeFileSync(p('m5-tampered.json'), Buffer.from(m5.toString().replace('"version":"1.5.0"', '"version":"1.5.1"')));
  cpSync(p('m5.json.uvpqsig'), p('m5-tampered.json.uvpqsig'));
  writeFileSync(p('m5-badsig.json'), m5);
  const badSig = Buffer.from(readFileSync(p('m5.json.uvpqsig')));
  badSig[badSig.length - 100] ^= 1;
  writeFileSync(p('m5-badsig.json.uvpqsig'), badSig);
  cpSync(p('dist'), p('dist-tampered'), { recursive: true });
  const exe = readFileSync(p('dist-tampered', 'uv-setup.exe'));
  exe[123_456] ^= 1;
  writeFileSync(p('dist-tampered', 'uv-setup.exe'), exe);

  const digest = (f: string) => createHash('sha256').update(readFileSync(p(f))).digest('hex');
  const state = (seq: number, sha: string, rootSetVersion = 1) =>
    `${JSON.stringify({ format: 'uv-release-state/1', certIssuedAtMs: '0', rootSetVersion, channels: { 'uv-browser/stable': { sequence: seq, manifestSha256: sha } } }, null, 2)}\n`;

  type Case = { name: string; expect: number; args: Record<string, string | string[]>; state?: string };
  // Lab R8-1: accepted revocation statements (the verifier's stored state; not re-verified by verify)
  const rev = (sig: number[]) => encodeRevocation({ rootSetVersion: 1, sequence: 2, issuedAtMs: 1_800_000_000_000, reason: 'drill', kem: [], sig, aead: [] });
  writeFileSync(p('rev-release.json'), rev([0x0102]));
  writeFileSync(p('rev-root.json'), rev([0x0104]));
  writeFileSync(p('rev-other.json'), rev([0x0101]));
  writeFileSync(p('rev-junk.json'), '{}');
  // Lab R8-13: the stored state before any revocation is a signed "baseline" listing no suites; none is refused.
  writeFileSync(p('rev-baseline.json'), encodeRevocation({ rootSetVersion: 1, sequence: 1, issuedAtMs: 1_800_000_000_000, reason: 'baseline', kem: [], sig: [], aead: [] }));
  const base = { roots: p('roots.json'), cert: p('cert-12.uvpqrk'), manifest: p('m5.json'), dir: p('dist'), product: 'uv-browser', channel: 'stable', revocation: p('rev-baseline.json') };
  const cases: Case[] = [
    { name: 'valid 2 of 3', expect: Exit.OK, args: base },
    { name: 'not newer (same manifest again)', expect: Exit.NOT_NEWER, args: base, state: state(5, digest('m5.json')) },
    { name: 'tampered file', expect: Exit.FILE, args: { ...base, dir: p('dist-tampered') } },
    { name: 'tampered manifest', expect: Exit.SIGNATURE, args: { ...base, manifest: p('m5-tampered.json') } },
    { name: 'bad manifest signature', expect: Exit.SIGNATURE, args: { ...base, manifest: p('m5-badsig.json') } },
    { name: 'wrong root (other pinned set)', expect: Exit.QUORUM, args: { ...base, roots: p('wrong-roots.json') } },
    { name: 'malformed root set (not canonical)', expect: Exit.CHAIN, args: { ...base, roots: p('roots-pretty.json') } },
    { name: 'rollback (sequence 4 after 5)', expect: Exit.ROLLBACK, args: { ...base, manifest: p('m4.json') }, state: state(5, digest('m5.json')) },
    { name: 'replay (sequence 5, other manifest)', expect: Exit.REPLAY, args: { ...base, manifest: p('m5b.json') }, state: state(5, digest('m5.json')) },
    { name: 'product mismatch', expect: Exit.MISMATCH, args: { ...base, manifest: p('mcli.json') } },
    { name: '1 of 3 roots', expect: Exit.QUORUM, args: { ...base, cert: p('c-r1.uvpqrk') } },
    { name: 'duplicate root signature', expect: Exit.QUORUM, args: { ...base, cert: p('cert-11.uvpqrk') } },
    { name: 'unknown root (r1 + outsider r4)', expect: Exit.QUORUM, args: { ...base, cert: p('cert-14.uvpqrk') } },
    { name: 'no update: r2 + r4 is 1 of set 1', expect: Exit.QUORUM, args: { ...base, cert: p('cert-24.uvpqrk'), manifest: p('m6.json') } },
    { name: 'root-set change signed by 1 of old', expect: Exit.QUORUM, args: { ...base, 'root-update': [p('upd-1.uvpqrs')], cert: p('cert-24.uvpqrk'), manifest: p('m6.json') } },
    { name: 'root-set change, duplicate signature', expect: Exit.QUORUM, args: { ...base, 'root-update': [p('upd-11.uvpqrs')], cert: p('cert-24.uvpqrk'), manifest: p('m6.json') } },
    { name: 'root-set change signed by 2 of old', expect: Exit.OK, args: { ...base, 'root-update': [p('upd-12.uvpqrs')], cert: p('cert-24.uvpqrk'), manifest: p('m6.json') }, state: state(5, digest('m5.json')) },
    { name: 'same update twice (version not +1)', expect: Exit.CHAIN, args: { ...base, 'root-update': [p('upd-12.uvpqrs'), p('upd-12.uvpqrs')], cert: p('cert-24.uvpqrk'), manifest: p('m6.json') } },
    { name: 'root-set rollback (set 1 after set 2)', expect: Exit.KEY_ROLLBACK, args: { ...base, manifest: p('m6.json') }, state: state(5, digest('m5.json'), 2) },
    { name: 'corrupt state file', expect: Exit.USAGE, args: base, state: '{"format":"uv-release-state/1"' },
    { name: 'max-age not a number', expect: Exit.USAGE, args: { ...base, 'max-age-days': 'soon' } },
    { name: 'missing --product', expect: Exit.USAGE, args: { ...base, product: [] } },
    { name: 'single-root set refused by the default min quorum 2', expect: Exit.QUORUM, args: { ...base, roots: p('lab-roots.json') } },
    { name: 'single-root set accepted with --min-quorum 1 (LAB)', expect: Exit.OK, args: { ...base, roots: p('lab-roots.json'), cert: p('c-r1.uvpqrk'), 'min-quorum': '1' } },
    { name: '2-of-3 set refused by --min-quorum 3', expect: Exit.QUORUM, args: { ...base, 'min-quorum': '3' } },
    { name: 'min-quorum 0 is a usage error', expect: Exit.USAGE, args: { ...base, 'min-quorum': '0' } },
    { name: 'missing --revocation is a usage error (R8-1)', expect: Exit.USAGE, args: { ...base, revocation: [] } },
    { name: 'accepted revocation of the release suite 0x0102 refuses (R8-1)', expect: Exit.CHAIN, args: { ...base, revocation: p('rev-release.json') } },
    { name: 'accepted revocation of the root suite 0x0104 refuses (R8-1)', expect: Exit.CHAIN, args: { ...base, revocation: p('rev-root.json') } },
    { name: 'accepted revocation of another suite changes nothing (R8-1)', expect: Exit.OK, args: { ...base, revocation: p('rev-other.json') } },
    { name: 'a revocation file that does not parse is a usage error (R8-1)', expect: Exit.USAGE, args: { ...base, revocation: p('rev-junk.json') } },
    { name: 'no revocation state (--revocation none) refuses every release (R8-13)', expect: Exit.CHAIN, args: { ...base, revocation: 'none' } },
    { name: 'reserve root set, before activation: 0x0104 roots certify (R8 reserve root)', expect: Exit.OK, args: { ...base, roots: p('roots-reserve.json') } },
    { name: 'reserve root set, before activation: reserve roots alone do not count (R8 reserve root)', expect: Exit.QUORUM, args: { ...base, roots: p('roots-reserve.json'), cert: p('cert-x12.uvpqrk') } },
    { name: 'reserve root set, 0x0104 revoked: reserve roots certify (R8 reserve root)', expect: Exit.OK, args: { ...base, roots: p('roots-reserve.json'), cert: p('cert-x12.uvpqrk'), revocation: p('rev-root.json') } },
    { name: 'reserve root set, 0x0104 revoked: 0x0104 roots no longer count (R8 reserve root)', expect: Exit.QUORUM, args: { ...base, roots: p('roots-reserve.json'), revocation: p('rev-root.json') } },
  ];

  console.log('\nverdicts (TS | Rust | expected):');
  for (const [i, c] of cases.entries()) {
    const argv = ['verify'];
    for (const [k, v] of Object.entries(c.args)) for (const x of Array.isArray(v) ? v : [v]) argv.push(`--${k}`, x);
    const out: { code: number | null; state: string | null }[] = [];
    for (const [j, cmd] of [[process.execPath, TOOL], [resolve(rust)]].entries()) {
      const st = p(`state-${i}-${j}.json`);
      if (c.state !== undefined) writeFileSync(st, c.state);
      const r = spawnSync(cmd[0], [...cmd.slice(1), ...argv, '--state', st], { encoding: 'utf8' });
      out.push({ code: r.status, state: existsSync(st) ? readFileSync(st, 'utf8') : null });
    }
    const [t, r] = out;
    const ok = t.code === c.expect && r.code === c.expect && t.state === r.state;
    if (!ok) failures++;
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${String(t.code).padStart(2)} | ${String(r.code).padStart(2)} | ${String(c.expect).padStart(2)}  ${c.name}${t.state === r.state ? '' : '  (state files differ)'}`);
  }
  console.log(`\n${cases.length - failures}/${cases.length} cases: TS and Rust agree with the expected exit code and leave identical state files`);
} finally {
  rmSync(w, { recursive: true, force: true });
}
process.exit(failures === 0 ? 0 : 1);
