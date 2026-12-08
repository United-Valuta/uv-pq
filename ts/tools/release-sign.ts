// UV-PQ release and update signing (migration-plan item 2.1): signed release manifests for UV apps,
// desktop builds, the browser, the CLI and UV-PQ's own releases. An independent layer on top of any
// platform signing (Android APK/AAB signing stays as Google Play requires it).
//
// Trust chain (verifier pins the ROOT public key only):
//   offline root   0x0104 SLH-DSA-SHA2-256s + Ed25519
//     └─ rotation statement (SPEC §8, issued by the root, with proof of possession by the new key)
//   release key    0x0102 ML-DSA-87 + Ed25519
//     └─ detached signature, context "uv-release/manifest"
//   manifest       canonical JSON (fixed key order, no whitespace) listing every file with size,
//                  SHA-256 and SHA3-512, and a monotonic `sequence` per product and channel.
//
// Commands (secret keys are only ever written protected with Argon2id, never inside a git work tree):
//   node tools/release-sign.ts keygen  --role root|release --out <prefix> (--passphrase-file F | --passphrase-env NAME)
//        writes <prefix>.pk (public key) and <prefix>.uvpqkey (protectSecretKey, Argon2id)
//   node tools/release-sign.ts certify --root-key root.uvpqkey (--root-passphrase-file F | --root-passphrase-env N)
//        --release-key release.uvpqkey (--passphrase-file F | --passphrase-env N) [--previous old-release.pk]
//        [--reason scheduled|compromise|suite-migration] --out release-key.uvpqrot
//   node tools/release-sign.ts sign    --key release.uvpqkey (--passphrase-file F | --passphrase-env N)
//        --root root.pk --cert release-key.uvpqrot --product P --version V --channel C --sequence N --dir <artifacts> --out release.json
//        writes release.json and release.json.uvpqsig; signs every regular file under --dir (recursively)
//   node tools/release-sign.ts verify  --root root.pk --cert release-key.uvpqrot --manifest release.json
//        [--sig release.json.uvpqsig] --dir <artifacts> --state <state.json> --product P --channel C [--max-age-days D]
//
// verify exit codes (stable; updaters switch on them):
//   0 OK            everything verified; state advanced to this sequence
//   1 USAGE         bad arguments, unreadable input, corrupt or unwritable state file
//   2 MALFORMED     manifest is not canonical / not valid, or an object cannot be decoded
//   3 CHAIN         root -> release-key rotation statement refused (wrong root, bad or missing signature,
//                   wrong suites, release key not certified)
//   4 SIGNATURE     manifest signature invalid (wrong key, wrong context, tampered manifest or signature)
//   5 FILE          a listed file is missing, not a regular file, or its size/SHA-256/SHA3-512 differs
//   6 ROLLBACK      sequence lower than the last one seen for this product/channel
//   7 REPLAY        same sequence as the last one seen, but a different manifest (equivocation)
//   8 NOT_NEWER     the exact manifest already seen (freeze / no update); state unchanged
//   9 MISMATCH      product or channel differs from what the caller expects
//  10 STALE         createdAt older than --max-age-days (freeze), or more than 1 day in the future
//  11 KEY_ROLLBACK  release-key statement issued before the newest one already seen (revoked key replay)

import { createHash } from 'node:crypto';
import { createReadStream, existsSync, lstatSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import * as uv from '../src/index.ts';
import type { Policy, PublicKey, SecretKey } from '../src/index.ts';

export const MANIFEST_CONTEXT = 'uv-release/manifest';
export const ROOT_SUITE = uv.SigSuite.SLHDSA256S_ED25519;
export const RELEASE_SUITE = uv.SigSuite.MLDSA87_ED25519;
const CHAIN_POLICY: Policy = { kem: [], aead: [uv.AeadSuite.AES256GCM], sig: [RELEASE_SUITE, ROOT_SUITE] };
const MANIFEST_POLICY: Policy = { kem: [], aead: [], sig: [RELEASE_SUITE] };
const MAX_MANIFEST = 16 * 1024 * 1024;
const MAX_FILES = 100_000;
const FUTURE_SLACK_MS = 24 * 3600 * 1000;

export const Exit = {
  OK: 0, USAGE: 1, MALFORMED: 2, CHAIN: 3, SIGNATURE: 4, FILE: 5, ROLLBACK: 6, REPLAY: 7, NOT_NEWER: 8,
  MISMATCH: 9, STALE: 10, KEY_ROLLBACK: 11,
} as const;
export type ExitCode = (typeof Exit)[keyof typeof Exit];

export class ReleaseError extends Error {
  readonly exit: ExitCode;
  constructor(exit: ExitCode, message: string) {
    super(message);
    this.exit = exit;
    this.name = 'ReleaseError';
  }
}
const fail = (exit: ExitCode, msg: string): never => { throw new ReleaseError(exit, msg); };

// ---- manifest ------------------------------------------------------------------------------

export interface ManifestFile { path: string; size: number; sha256: string; sha3_512: string }
export interface Manifest {
  product: string;
  version: string;
  channel: string;
  files: ManifestFile[];
  createdAt: string;
  sequence: number;
}
const MANIFEST_KEYS = ['product', 'version', 'channel', 'files', 'createdAt', 'sequence'];
const FILE_KEYS = ['path', 'size', 'sha256', 'sha3_512'];
const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const SEGMENT_RE = /^[A-Za-z0-9 ._+@=,~()-]{1,255}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** Relative POSIX path, ASCII, no '.'/'..' segments, nothing Windows would rewrite (trailing dot/space). */
function checkPath(p: unknown): string {
  if (typeof p !== 'string' || p.length === 0 || p.length > 1024) return fail(Exit.MALFORMED, 'file path');
  for (const s of p.split('/')) {
    if (!SEGMENT_RE.test(s) || s === '.' || s === '..' || s.endsWith('.') || s.endsWith(' ') || s.startsWith(' ')) {
      fail(Exit.MALFORMED, `file path segment ${JSON.stringify(s)}`);
    }
  }
  return p;
}

function checkManifest(m: Manifest): void {
  if (typeof m.product !== 'string' || !NAME_RE.test(m.product)) fail(Exit.MALFORMED, 'product');
  if (typeof m.version !== 'string' || !VERSION_RE.test(m.version)) fail(Exit.MALFORMED, 'version');
  if (typeof m.channel !== 'string' || !NAME_RE.test(m.channel)) fail(Exit.MALFORMED, 'channel');
  if (typeof m.createdAt !== 'string' || !ISO_RE.test(m.createdAt) || new Date(m.createdAt).toISOString() !== m.createdAt) {
    fail(Exit.MALFORMED, 'createdAt');
  }
  if (!Number.isSafeInteger(m.sequence) || m.sequence < 1) fail(Exit.MALFORMED, 'sequence');
  if (!Array.isArray(m.files) || m.files.length === 0 || m.files.length > MAX_FILES) fail(Exit.MALFORMED, 'files');
  const seen = new Set<string>();
  let prev = '';
  for (const f of m.files) {
    if (typeof f !== 'object' || f === null || Object.keys(f).join() !== FILE_KEYS.join()) fail(Exit.MALFORMED, 'file entry keys');
    checkPath(f.path);
    if (prev !== '' && !(f.path > prev)) fail(Exit.MALFORMED, 'files not strictly sorted by path');
    prev = f.path;
    // Case-insensitive file systems (Windows, macOS) would map two such entries onto one file.
    const folded = f.path.toLowerCase();
    if (seen.has(folded)) fail(Exit.MALFORMED, `duplicate path (case-insensitive) ${f.path}`);
    seen.add(folded);
    if (!Number.isSafeInteger(f.size) || f.size < 0) fail(Exit.MALFORMED, 'file size');
    if (typeof f.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(f.sha256)) fail(Exit.MALFORMED, 'sha256');
    if (typeof f.sha3_512 !== 'string' || !/^[0-9a-f]{128}$/.test(f.sha3_512)) fail(Exit.MALFORMED, 'sha3_512');
  }
}

/** The signed bytes: UTF-8 JSON, fixed key order, no whitespace, no trailing newline. */
export function canonicalManifest(m: Manifest): Buffer {
  checkManifest(m);
  const ordered = {
    product: m.product, version: m.version, channel: m.channel,
    files: m.files.map((f) => ({ path: f.path, size: f.size, sha256: f.sha256, sha3_512: f.sha3_512 })),
    createdAt: m.createdAt, sequence: m.sequence,
  };
  return Buffer.from(JSON.stringify(ordered), 'utf8');
}

/** Strict parse: the bytes must be exactly the canonical encoding of what they decode to. */
export function parseManifest(bytes: Uint8Array): Manifest {
  if (bytes.length > MAX_MANIFEST) fail(Exit.MALFORMED, 'manifest too large');
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return fail(Exit.MALFORMED, 'manifest is not UTF-8 JSON');
  }
  if (typeof v !== 'object' || v === null || Array.isArray(v) || Object.keys(v).join() !== MANIFEST_KEYS.join()) {
    fail(Exit.MALFORMED, 'manifest keys or key order');
  }
  const m = v as Manifest;
  if (!canonicalManifest(m).equals(Buffer.from(bytes))) fail(Exit.MALFORMED, 'manifest is not canonical');
  return m;
}

export async function hashFile(path: string): Promise<{ size: number; sha256: string; sha3_512: string }> {
  const a = createHash('sha256');
  const b = createHash('sha3-512');
  let size = 0;
  for await (const chunk of createReadStream(path)) {
    a.update(chunk as Buffer);
    b.update(chunk as Buffer);
    size += (chunk as Buffer).length;
  }
  return { size, sha256: a.digest('hex'), sha3_512: b.digest('hex') };
}

function listFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (rel: string) => {
    for (const e of readdirSync(join(dir, rel), { withFileTypes: true })) {
      const r = rel === '' ? e.name : `${rel}/${e.name}`;
      if (e.isDirectory()) walk(r);
      else if (e.isFile()) out.push(r);
      else fail(Exit.USAGE, `not a regular file or directory (symlinks are refused): ${r}`);
    }
  };
  walk('');
  return out.sort();
}

/** Builds the manifest for every regular file under `dir`. */
export async function buildManifest(args: { product: string; version: string; channel: string; sequence: number; dir: string; createdAt?: string }): Promise<Manifest> {
  const files: ManifestFile[] = [];
  for (const path of listFiles(args.dir)) files.push({ path, ...(await hashFile(join(args.dir, path))) });
  const m: Manifest = {
    product: args.product, version: args.version, channel: args.channel, files,
    createdAt: args.createdAt ?? new Date().toISOString(), sequence: args.sequence,
  };
  checkManifest(m);
  return m;
}

// ---- keys and the root -> release-key statement --------------------------------------------

export function generateRole(role: 'root' | 'release'): SecretKey {
  return uv.generateSigKey(role === 'root' ? ROOT_SUITE : RELEASE_SUITE);
}

/** The root certifies a release key. `previous` = the release key it replaces (or the root itself for the first one). */
export function certifyReleaseKey(args: { root: SecretKey; release: SecretKey; previous?: PublicKey; reason?: number; issuedAtMs?: bigint }): Buffer {
  if (args.root.suite !== ROOT_SUITE) fail(Exit.USAGE, 'root key must be suite 0x0104');
  if (args.release.suite !== RELEASE_SUITE) fail(Exit.USAGE, 'release key must be suite 0x0102');
  const now = args.issuedAtMs ?? BigInt(Date.now());
  return uv.issueRotation({
    authority: args.root,
    oldKey: args.previous ?? args.root.publicKey,
    newKey: args.release.publicKey,
    newSecret: args.release,
    issuedAtMs: now,
    oldKeyNotAfterMs: now,
    reason: args.reason ?? uv.RotationReason.Scheduled,
  });
}

/** Verifies the statement against the pinned root and returns the certified release key. Exit 3 on any failure. */
export function verifyChain(rootPub: PublicKey, cert: Uint8Array): { releaseKey: PublicKey; issuedAtMs: bigint } {
  if (rootPub.kind !== uv.Kind.SigPublicKey || rootPub.suite !== ROOT_SUITE) fail(Exit.CHAIN, 'pinned root must be a 0x0104 signature key');
  let rot: uv.Rotation;
  try {
    rot = uv.verifyRotation(cert, rootPub, CHAIN_POLICY);
  } catch (e) {
    return fail(Exit.CHAIN, `release-key statement refused: ${(e as Error).message}`);
  }
  if (!rot.authorityKid.equals(rootPub.kid)) fail(Exit.CHAIN, 'statement not issued by the pinned root');
  if (rot.newKey.kind !== uv.Kind.SigPublicKey || rot.newKey.suite !== RELEASE_SUITE) fail(Exit.CHAIN, 'certified key is not a 0x0102 signature key');
  return { releaseKey: rot.newKey, issuedAtMs: rot.issuedAtMs };
}

export function signManifest(release: SecretKey, manifestBytes: Uint8Array): Buffer {
  if (release.suite !== RELEASE_SUITE) fail(Exit.USAGE, 'release key must be suite 0x0102');
  const sig = uv.sign(release, MANIFEST_CONTEXT, manifestBytes);
  if (!uv.verify(release.publicKey, MANIFEST_CONTEXT, manifestBytes, sig, MANIFEST_POLICY)) fail(Exit.SIGNATURE, 'self-check of the new signature failed');
  return sig;
}

// ---- state (anti-rollback) -----------------------------------------------------------------

export interface ReleaseState {
  format: 'uv-release-state/1';
  /** Newest release-key statement seen (decimal ms); older statements are refused. */
  certIssuedAtMs: string;
  channels: Record<string, { sequence: number; manifestSha256: string }>;
}

function readState(path: string): ReleaseState {
  if (!existsSync(path)) return { format: 'uv-release-state/1', certIssuedAtMs: '0', channels: {} };
  let s: ReleaseState;
  try {
    s = JSON.parse(readFileSync(path, 'utf8')) as ReleaseState;
  } catch {
    return fail(Exit.USAGE, 'state file is corrupt (refusing to treat it as empty)');
  }
  const okEntry = (e: { sequence: number; manifestSha256: string }) =>
    typeof e === 'object' && e !== null && Number.isSafeInteger(e.sequence) && e.sequence >= 1 && /^[0-9a-f]{64}$/.test(e.manifestSha256);
  if (s?.format !== 'uv-release-state/1' || typeof s.certIssuedAtMs !== 'string' || !/^\d{1,20}$/.test(s.certIssuedAtMs) ||
    typeof s.channels !== 'object' || s.channels === null || !Object.values(s.channels).every(okEntry)) {
    fail(Exit.USAGE, 'state file is corrupt (refusing to treat it as empty)');
  }
  return s;
}

function writeState(path: string, s: ReleaseState): void {
  const tmp = `${path}.${process.pid}.tmp`;
  try {
    writeFileSync(tmp, `${JSON.stringify(s, null, 2)}\n`, { mode: 0o600 });
    renameSync(tmp, path);
  } catch (e) {
    rmSync(tmp, { force: true });
    fail(Exit.USAGE, `cannot write state file: ${(e as Error).message}`);
  }
}

// ---- verify --------------------------------------------------------------------------------

export interface VerifyArgs {
  root: Uint8Array; // encoded pinned root public key
  cert: Uint8Array;
  manifest: Uint8Array;
  signature: Uint8Array;
  dir: string;
  statePath: string;
  product: string;
  channel: string;
  maxAgeDays?: number;
  nowMs?: number;
}
export interface VerifyResult { exit: ExitCode; message: string; manifest?: Manifest }

/**
 * Order: chain -> signature over the raw bytes -> parse -> product/channel -> freshness -> state
 * (rollback/replay/not-newer) -> file hashes -> state update. Nothing is parsed before it is authenticated,
 * and the state advances only when every check passed.
 */
export async function verifyRelease(a: VerifyArgs): Promise<VerifyResult> {
  try {
    let rootPub: PublicKey;
    try {
      rootPub = uv.decodePublicKey(a.root, uv.Kind.SigPublicKey, CHAIN_POLICY);
    } catch (e) {
      return fail(Exit.CHAIN, `pinned root cannot be decoded: ${(e as Error).message}`);
    }
    const { releaseKey, issuedAtMs } = verifyChain(rootPub, a.cert);
    let ok = false;
    try {
      ok = uv.verify(releaseKey, MANIFEST_CONTEXT, a.manifest, a.signature, MANIFEST_POLICY);
    } catch {
      ok = false;
    }
    if (!ok) fail(Exit.SIGNATURE, 'manifest signature invalid');
    const m = parseManifest(a.manifest);
    if (m.product !== a.product || m.channel !== a.channel) {
      fail(Exit.MISMATCH, `manifest is for ${m.product}/${m.channel}, expected ${a.product}/${a.channel}`);
    }
    const now = a.nowMs ?? Date.now();
    const created = Date.parse(m.createdAt);
    if (created > now + FUTURE_SLACK_MS) fail(Exit.STALE, 'createdAt is in the future');
    if (a.maxAgeDays !== undefined && now - created > a.maxAgeDays * 86400_000) fail(Exit.STALE, `release older than ${a.maxAgeDays} days`);

    const state = readState(a.statePath);
    if (issuedAtMs < BigInt(state.certIssuedAtMs)) fail(Exit.KEY_ROLLBACK, 'release-key statement older than one already seen');
    const key = `${m.product}/${m.channel}`;
    const digest = createHash('sha256').update(a.manifest).digest('hex');
    const last = state.channels[key];
    if (last) {
      if (m.sequence < last.sequence) fail(Exit.ROLLBACK, `sequence ${m.sequence} < last seen ${last.sequence}`);
      if (m.sequence === last.sequence) {
        if (digest !== last.manifestSha256) fail(Exit.REPLAY, `sequence ${m.sequence} already used by a different manifest`);
        fail(Exit.NOT_NEWER, `sequence ${m.sequence} already installed`);
      }
    }

    for (const f of m.files) {
      const p = join(a.dir, ...f.path.split('/'));
      let st;
      try {
        st = lstatSync(p);
      } catch {
        return fail(Exit.FILE, `missing: ${f.path}`);
      }
      if (!st.isFile()) fail(Exit.FILE, `not a regular file: ${f.path}`);
      if (st.size !== f.size) fail(Exit.FILE, `size differs: ${f.path}`);
      const h = await hashFile(p);
      if (h.size !== f.size || h.sha256 !== f.sha256 || h.sha3_512 !== f.sha3_512) fail(Exit.FILE, `hash differs: ${f.path}`);
    }

    state.channels[key] = { sequence: m.sequence, manifestSha256: digest };
    if (issuedAtMs > BigInt(state.certIssuedAtMs)) state.certIssuedAtMs = issuedAtMs.toString();
    writeState(a.statePath, state);
    return { exit: Exit.OK, message: `OK ${m.product}/${m.channel} ${m.version} sequence ${m.sequence}, ${m.files.length} file(s)`, manifest: m };
  } catch (e) {
    if (e instanceof ReleaseError) return { exit: e.exit, message: e.message };
    return { exit: Exit.USAGE, message: (e as Error).message };
  }
}

// ---- command line --------------------------------------------------------------------------

function parseArgs(argv: string[]): Map<string, string[]> {
  const m = new Map<string, string[]>();
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i];
    if (!k.startsWith('--') || i + 1 >= argv.length) fail(Exit.USAGE, `bad argument: ${k}`);
    m.set(k.slice(2), [...(m.get(k.slice(2)) ?? []), argv[i + 1]]);
  }
  return m;
}
function opt(m: Map<string, string[]>, k: string): string | undefined {
  const v = m.get(k);
  if (v && v.length !== 1) fail(Exit.USAGE, `--${k} given more than once`);
  return v?.[0];
}
function req(m: Map<string, string[]>, k: string): string {
  return opt(m, k) ?? fail(Exit.USAGE, `--${k} is required`);
}
function passphrase(m: Map<string, string[]>, prefix = ''): string {
  const file = opt(m, `${prefix}passphrase-file`);
  const env = opt(m, `${prefix}passphrase-env`);
  if ((file === undefined) === (env === undefined)) fail(Exit.USAGE, `give exactly one of --${prefix}passphrase-file / --${prefix}passphrase-env`);
  const p = file !== undefined ? readFileSync(file, 'utf8').replace(/\r?\n$/, '') : (process.env[env!] ?? fail(Exit.USAGE, `environment variable ${env} is not set`));
  if (p.length < 12) fail(Exit.USAGE, 'passphrase must be at least 12 characters');
  return p;
}

/** Secret keys never go into a repository: refuse any path inside a git work tree. */
export function refuseInsideGitWorkTree(path: string): void {
  let d = dirname(resolve(path));
  for (;;) {
    if (existsSync(join(d, '.git'))) fail(Exit.USAGE, `refusing to write a secret key inside a git work tree (${d})`);
    const up = dirname(d);
    if (up === d) return;
    d = up;
  }
}

function loadSecret(path: string, pass: string): SecretKey {
  return uv.unprotectSecretKey(readFileSync(path), { passphrase: pass }, uv.Kind.SigSecretKey, CHAIN_POLICY).key;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  const m = parseArgs(rest);
  switch (cmd) {
    case 'keygen': {
      const role = req(m, 'role');
      if (role !== 'root' && role !== 'release') fail(Exit.USAGE, '--role root|release');
      const out = req(m, 'out');
      refuseInsideGitWorkTree(`${out}.uvpqkey`);
      const pass = passphrase(m);
      const sk = generateRole(role as 'root' | 'release');
      writeFileSync(`${out}.uvpqkey`, uv.protectSecretKey(sk, { passphrase: pass }, `uv-release/${role}`), { flag: 'wx', mode: 0o600 });
      writeFileSync(`${out}.pk`, uv.encodePublicKey(sk.publicKey), { flag: 'wx' });
      console.log(`${role} suite 0x${sk.suite.toString(16).padStart(4, '0')} kid ${sk.publicKey.kid.toString('hex')}`);
      return Exit.OK;
    }
    case 'certify': {
      const root = loadSecret(req(m, 'root-key'), passphrase(m, 'root-'));
      const release = loadSecret(req(m, 'release-key'), passphrase(m));
      const prevPath = opt(m, 'previous');
      const previous = prevPath ? uv.decodePublicKey(readFileSync(prevPath), uv.Kind.SigPublicKey, CHAIN_POLICY) : undefined;
      const reasons: Record<string, number> = {
        scheduled: uv.RotationReason.Scheduled, compromise: uv.RotationReason.Compromise, 'suite-migration': uv.RotationReason.SuiteMigration,
      };
      const reason = reasons[opt(m, 'reason') ?? 'scheduled'] ?? fail(Exit.USAGE, '--reason scheduled|compromise|suite-migration');
      const cert = certifyReleaseKey({ root, release, previous, reason });
      verifyChain(root.publicKey, cert);
      writeFileSync(req(m, 'out'), cert, { flag: 'wx' });
      console.log(`certified release kid ${release.publicKey.kid.toString('hex')} under root kid ${root.publicKey.kid.toString('hex')} (${cert.length} bytes)`);
      return Exit.OK;
    }
    case 'sign': {
      const release = loadSecret(req(m, 'key'), passphrase(m));
      const cert = readFileSync(req(m, 'cert'));
      const dir = req(m, 'dir');
      const out = req(m, 'out');
      const relOut = relative(resolve(dir), resolve(out));
      if (!relOut.startsWith('..') && !relOut.startsWith(sep) && !/^[A-Za-z]:/.test(relOut)) fail(Exit.USAGE, '--out must be outside --dir');
      const sequence = Number(req(m, 'sequence'));
      const manifest = await buildManifest({ product: req(m, 'product'), version: req(m, 'version'), channel: req(m, 'channel'), sequence, dir });
      const bytes = canonicalManifest(manifest);
      // Self-check: the release key must be the one the root certified, or every verifier would refuse it.
      const root = uv.decodePublicKey(readFileSync(req(m, 'root')), uv.Kind.SigPublicKey, CHAIN_POLICY);
      if (!verifyChain(root, cert).releaseKey.kid.equals(release.publicKey.kid)) fail(Exit.CHAIN, '--cert does not certify --key');
      const sig = signManifest(release, bytes);
      writeFileSync(out, bytes, { flag: 'wx' });
      writeFileSync(`${out}.uvpqsig`, sig, { flag: 'wx' });
      console.log(`signed ${manifest.product}/${manifest.channel} ${manifest.version} sequence ${sequence}: ${manifest.files.length} file(s), manifest ${bytes.length} bytes, signature ${sig.length} bytes`);
      return Exit.OK;
    }
    case 'verify': {
      const manifestPath = req(m, 'manifest');
      const maxAge = opt(m, 'max-age-days');
      const r = await verifyRelease({
        root: readFileSync(req(m, 'root')),
        cert: readFileSync(req(m, 'cert')),
        manifest: readFileSync(manifestPath),
        signature: readFileSync(opt(m, 'sig') ?? `${manifestPath}.uvpqsig`),
        dir: req(m, 'dir'),
        statePath: req(m, 'state'),
        product: req(m, 'product'),
        channel: req(m, 'channel'),
        maxAgeDays: maxAge === undefined ? undefined : Number(maxAge),
      });
      (r.exit === Exit.OK ? console.log : console.error)(r.message);
      return r.exit;
    }
    default:
      return fail(Exit.USAGE, 'usage: release-sign.ts keygen|certify|sign|verify ... (see header of tools/release-sign.ts)');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (e) => {
      console.error(e instanceof Error ? e.message : String(e));
      process.exitCode = e instanceof ReleaseError ? e.exit : Exit.USAGE;
    },
  );
}
