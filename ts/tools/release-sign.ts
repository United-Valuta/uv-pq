// UV-PQ release and update signing (migration-plan item 2.1): signed release manifests for UV apps,
// desktop builds, the browser, the CLI and UV-PQ's own releases. An independent layer on top of any
// platform signing (Android APK/AAB signing stays as Google Play requires it).
//
// Trust chain (verifiers pin a ROOT SET; no single person can certify a release key):
//   root set       {version, k, roots: [0x0104 SLH-DSA-SHA2-256s + Ed25519 public keys]}, recommended 2-of-3.
//                  Changing it needs k distinct roots of the OLD set and raises the version by exactly 1.
//   release-key statement   canonical JSON naming the release key, signed separately by at least k distinct
//                  pinned roots (context "uv-release/release-key"), with proof of possession by the release key
//                  (context "uv-release/release-key-pop").
//   release key    0x0102 ML-DSA-87 + Ed25519 (reserve, after a revocation of 0x0102: 0x0104 SLH-DSA-256s + Ed25519)
//     └─ detached signature, context "uv-release/manifest"
//   manifest       canonical JSON (fixed key order, no whitespace) listing every file with size,
//                  SHA-256 and SHA3-512, and a monotonic `sequence` per product and channel.
// A k = 1, n = 1 root set still works (LAB only).
// Reserve root suite (format uv-release-rootset/2, Lab R8 item 3): reserveK of reserveRoots (0x0102 ML-DSA-87 +
// Ed25519) count only with the 0x0104 quorum in the revocation of 0x0104, and alone once it is accepted.
//
// Commands (secret keys are only ever written protected with Argon2id, never inside a git work tree):
//   keygen  --role root|release|reserve|reserve-root --out <prefix> (--passphrase-file F | --passphrase-env NAME)
//        writes <prefix>.pk (public key) and <prefix>.uvpqkey (protectSecretKey, Argon2id)
//   rootset --version V --k K --root a.pk --root b.pk [--root ...] [--reserve-k KR --reserve-root r.pk ...] --out roots.json
//        writes a canonical root set (pin version 1 in every verifier)
//   rootset-update --set roots-v2.json --out roots-v2.uvpqrs
//        wraps a new root set for co-signing by the CURRENT set's roots (then `certify --in`, `merge`)
//   certify --release-key release.uvpqkey (--passphrase-file F | --passphrase-env N) [--previous old-release.pk]
//        [--reason scheduled|compromise|suite-migration] --out release-key.uvpqrk
//        [--root-key root.uvpqkey (--root-passphrase-file F | --root-passphrase-env N)]
//        creates a release-key statement with proof of possession (and the first root signature with --root-key)
//   certify --in <bundle> --root-key root.uvpqkey (--root-passphrase-file F | --root-passphrase-env N) --out <bundle>
//        co-signs a release-key statement (.uvpqrk) or a root-set update (.uvpqrs) with one more root
//   merge   --in a --in b [--in ...] --out <bundle>
//        unions the root signatures of copies of the same statement (one per root)
//   sign    --key release.uvpqkey (--passphrase-file F | --passphrase-env N) --roots roots.json [--root-update u.uvpqrs ...]
//        --cert release-key.uvpqrk --product P --version V --channel C --sequence N --dir <artifacts> --out release.json
//        writes release.json and release.json.uvpqsig; signs every regular file under --dir (recursively)
//   verify  --roots roots.json [--root-update u.uvpqrs ...] --cert release-key.uvpqrk --manifest release.json
//        [--sig release.json.uvpqsig] --dir <artifacts> --state <state.json> --product P --channel C
//        --revocation <accepted-statement>|none [--max-age-days D] [--min-quorum Q (default 2)]
//
// verify exit codes (stable; updaters switch on them; the Rust verifier rust/uvpq/src/release.rs returns the same):
//   0 OK            everything verified; state advanced to this sequence
//   1 USAGE         bad arguments, unreadable input, corrupt or unwritable state file
//   2 MALFORMED     manifest is not canonical / not valid
//   3 CHAIN         root set, root-set update or release-key statement malformed or not canonical, an update that
//                   does not raise the version by exactly 1, no valid proof of possession, certified key not 0x0102
//   4 SIGNATURE     manifest signature invalid (wrong key, wrong context, tampered manifest or signature)
//   5 FILE          a listed file is missing, not a regular file, or its size/SHA-256/SHA3-512 differs
//   6 ROLLBACK      sequence lower than the last one seen for this product/channel
//   7 REPLAY        same sequence as the last one seen, but a different manifest (equivocation)
//   8 NOT_NEWER     the exact manifest already seen (freeze / no update); state unchanged
//   9 MISMATCH      product or channel differs from what the caller expects
//  10 STALE         createdAt older than --max-age-days (freeze), or more than 1 day in the future
//  11 KEY_ROLLBACK  release-key statement issued before the newest one already seen (revoked key replay),
//                   or a root set older than the newest one already seen
//  12 QUORUM        fewer than k distinct pinned roots validly signed the release-key statement or root-set update
//                   (duplicates, unknown roots and wrong contexts do not count)

import { createHash } from 'node:crypto';
import { createReadStream, existsSync, lstatSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import * as uv from '../src/index.ts';
import type { Policy, PublicKey, SecretKey } from '../src/index.ts';
import { applyRevocation, checkRevocationState, parseRevocation } from './suite-revocation.ts';
import type { RevocationState } from './suite-revocation.ts';

export const MANIFEST_CONTEXT = 'uv-release/manifest';
export const KEY_CONTEXT = 'uv-release/release-key';
export const POP_CONTEXT = 'uv-release/release-key-pop';
export const ROOTSET_CONTEXT = 'uv-release/root-set';
export const ROOT_SUITE = uv.SigSuite.SLHDSA256S_ED25519;
export const RELEASE_SUITE = uv.SigSuite.MLDSA87_ED25519;
/**
 * Reserve release suite (Lab R8 retest, 2026-12-30): pre-installed in every verifier so that, after a revocation of
 * the release suite 0x0102, an installed app still accepts the recovery update. The roots (0x0104) certify a fresh
 * release key in this hash-based suite; no software update is needed first. Used only after 0x0102 is revoked.
 * Revoking 0x0104 removes the root suite as well; that case has no in-band recovery (runbook section F).
 */
export const RESERVE_RELEASE_SUITE = uv.SigSuite.SLHDSA256S_ED25519;
const KEYFILE_POLICY: Policy = { kem: [], aead: [uv.AeadSuite.AES256GCM], sig: [RELEASE_SUITE, ROOT_SUITE] };
const ROOT_POLICY: Policy = { kem: [], aead: [], sig: [ROOT_SUITE] };
/**
 * Reserve ROOT suite (Lab R8 item 3, maintainers' decision relayed 2026-12-31): ML-DSA-87 + Ed25519, a lattice family
 * next to the hash-based root suite 0x0104, pre-installed in root sets of format /2; keys offline, held apart from the
 * 0x0104 roots. Its roots count only together with the 0x0104 quorum in the statement that revokes 0x0104 (the
 * activation), and alone once a revocation of 0x0104 has been accepted. Same as Rust RESERVE_ROOT_SUITE.
 */
export const RESERVE_ROOT_SUITE = uv.SigSuite.MLDSA87_ED25519;
const RESERVE_ROOT_POLICY: Policy = { kem: [], aead: [], sig: [RESERVE_ROOT_SUITE] };
const ANY_ROOT_POLICY: Policy = { kem: [], aead: [], sig: [ROOT_SUITE, RESERVE_ROOT_SUITE] };
/** Which roots decide: the 0x0104 roots, or, after an accepted revocation of 0x0104, the reserve roots. */
export type RootMode = 'primary' | 'reserve';
const RELEASE_POLICY: Policy = { kem: [], aead: [], sig: [RELEASE_SUITE, RESERVE_RELEASE_SUITE] };
const isReleaseSuite = (suite: number) => suite === RELEASE_SUITE || suite === RESERVE_RELEASE_SUITE;
const MAX_MANIFEST = 16 * 1024 * 1024;
const MAX_FILES = 100_000;
const MAX_ROOTS = 16;
const MAX_BUNDLE_SIGS = 64;
const MAX_FIELD = 64 * 1024;
const MAX_UPDATES = 64;
const FUTURE_SLACK_MS = 24 * 3600 * 1000;

export const Exit = {
  OK: 0, USAGE: 1, MALFORMED: 2, CHAIN: 3, SIGNATURE: 4, FILE: 5, ROLLBACK: 6, REPLAY: 7, NOT_NEWER: 8,
  MISMATCH: 9, STALE: 10, KEY_ROLLBACK: 11, QUORUM: 12,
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

/** Strict JSON object read: UTF-8 (no BOM), exactly these keys in this order. Callers then compare
 *  the input bytes with the canonical re-encoding, so only the canonical form is accepted. */
function strictObject(bytes: Uint8Array, keys: string[], exit: ExitCode, what: string, max: number): Record<string, unknown> {
  if (bytes.length > max) fail(exit, `${what} too large`);
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return fail(exit, `${what} is not UTF-8 JSON`);
  }
  if (typeof v !== 'object' || v === null || Array.isArray(v) || Object.keys(v).join('\n') !== keys.join('\n')) {
    fail(exit, `${what} keys or key order`);
  }
  return v as Record<string, unknown>;
}

const HEX_RE = /^(?:[0-9a-f]{2})+$/;
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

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

/** A real calendar instant in exactly the toISOString form (no 30 February, no hour 24). */
function isCanonicalIso(s: unknown): s is string {
  if (typeof s !== 'string' || !ISO_RE.test(s)) return false;
  const t = Date.parse(s);
  return Number.isFinite(t) && new Date(t).toISOString() === s;
}

function checkManifest(m: Manifest): void {
  if (typeof m.product !== 'string' || !NAME_RE.test(m.product)) fail(Exit.MALFORMED, 'product');
  if (typeof m.version !== 'string' || !VERSION_RE.test(m.version)) fail(Exit.MALFORMED, 'version');
  if (typeof m.channel !== 'string' || !NAME_RE.test(m.channel)) fail(Exit.MALFORMED, 'channel');
  if (!isCanonicalIso(m.createdAt)) fail(Exit.MALFORMED, 'createdAt');
  if (!Number.isSafeInteger(m.sequence) || m.sequence < 1) fail(Exit.MALFORMED, 'sequence');
  if (!Array.isArray(m.files) || m.files.length === 0 || m.files.length > MAX_FILES) fail(Exit.MALFORMED, 'files');
  const seen = new Set<string>();
  let prev = '';
  for (const f of m.files) {
    if (typeof f !== 'object' || f === null || Object.keys(f).join('\n') !== FILE_KEYS.join('\n')) fail(Exit.MALFORMED, 'file entry keys');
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
  const m = strictObject(bytes, MANIFEST_KEYS, Exit.MALFORMED, 'manifest', MAX_MANIFEST) as unknown as Manifest;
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

// ---- root set ------------------------------------------------------------------------------

export const ROOTSET_FORMAT = 'uv-release-rootset/1';
export const ROOTSET_FORMAT_RESERVE = 'uv-release-rootset/2';
const ROOTSET_KEYS = ['format', 'version', 'k', 'roots'];
const ROOTSET_KEYS_RESERVE = ['format', 'version', 'k', 'roots', 'reserveK', 'reserveRoots'];
/** reserve (format /2): the reserve root suite, 0x0102 keys and their own k. */
export interface RootSet { version: number; k: number; roots: PublicKey[]; reserve?: { k: number; roots: PublicKey[] } }

/** Canonical root set: roots as hex of their encoded public keys, sorted ascending, distinct; 1 <= k <= n <= 16. */
export function encodeRootSet(s: RootSet): Buffer {
  if (!Number.isSafeInteger(s.version) || s.version < 1) fail(Exit.CHAIN, 'root set version');
  if (!Array.isArray(s.roots) || s.roots.length < 1 || s.roots.length > MAX_ROOTS) fail(Exit.CHAIN, `root set needs 1..${MAX_ROOTS} roots`);
  if (!Number.isSafeInteger(s.k) || s.k < 1 || s.k > s.roots.length) fail(Exit.CHAIN, 'root set k must be 1..n');
  const hexes = s.roots.map((r) => {
    if (r.kind !== uv.Kind.SigPublicKey || r.suite !== ROOT_SUITE) fail(Exit.CHAIN, 'every root must be a 0x0104 signature key');
    return hex(uv.encodePublicKey(r));
  }).sort();
  for (let i = 1; i < hexes.length; i++) if (hexes[i] === hexes[i - 1]) fail(Exit.CHAIN, 'duplicate root in root set');
  if (s.reserve === undefined) return Buffer.from(JSON.stringify({ format: ROOTSET_FORMAT, version: s.version, k: s.k, roots: hexes }), 'utf8');
  const r = s.reserve;
  if (!Array.isArray(r.roots) || r.roots.length < 1 || r.roots.length > MAX_ROOTS) fail(Exit.CHAIN, `reserve root suite needs 1..${MAX_ROOTS} roots`);
  if (!Number.isSafeInteger(r.k) || r.k < 1 || r.k > r.roots.length) fail(Exit.CHAIN, 'root set reserveK must be 1..n');
  const rhexes = r.roots.map((x) => {
    if (x.kind !== uv.Kind.SigPublicKey || x.suite !== RESERVE_ROOT_SUITE) fail(Exit.CHAIN, 'every reserve root must be a 0x0102 signature key');
    if (s.roots.some((p) => p.kid.equals(x.kid))) fail(Exit.CHAIN, 'a reserve root is also a 0x0104 root');
    return hex(uv.encodePublicKey(x));
  }).sort();
  for (let i = 1; i < rhexes.length; i++) if (rhexes[i] === rhexes[i - 1]) fail(Exit.CHAIN, 'duplicate reserve root in root set');
  return Buffer.from(JSON.stringify({ format: ROOTSET_FORMAT_RESERVE, version: s.version, k: s.k, roots: hexes, reserveK: r.k, reserveRoots: rhexes }), 'utf8');
}

/** Strict parse of a pinned root set or of the new set inside an update. Any defect: exit 3. */
export function parseRootSet(bytes: Uint8Array): RootSet {
  const withReserve = Buffer.from(bytes).subarray(0, 64).toString('latin1').startsWith(`{"format":"${ROOTSET_FORMAT_RESERVE}"`);
  const v = strictObject(bytes, withReserve ? ROOTSET_KEYS_RESERVE : ROOTSET_KEYS, Exit.CHAIN, 'root set', MAX_FIELD);
  if (v.format !== (withReserve ? ROOTSET_FORMAT_RESERVE : ROOTSET_FORMAT)) fail(Exit.CHAIN, 'root set format');
  if (!Array.isArray(v.roots) || v.roots.length < 1 || v.roots.length > MAX_ROOTS) fail(Exit.CHAIN, `root set needs 1..${MAX_ROOTS} roots`);
  const roots = (v.roots as unknown[]).map((h) => {
    if (typeof h !== 'string' || !HEX_RE.test(h)) return fail(Exit.CHAIN, 'root is not lowercase hex');
    try {
      return uv.decodePublicKey(Buffer.from(h, 'hex'), uv.Kind.SigPublicKey, ROOT_POLICY);
    } catch (e) {
      return fail(Exit.CHAIN, `root cannot be decoded as a 0x0104 key: ${(e as Error).message}`);
    }
  });
  const s: RootSet = { version: v.version as number, k: v.k as number, roots };
  if (withReserve) {
    if (!Array.isArray(v.reserveRoots) || v.reserveRoots.length < 1 || v.reserveRoots.length > MAX_ROOTS) fail(Exit.CHAIN, `reserve root suite needs 1..${MAX_ROOTS} roots`);
    const rroots = (v.reserveRoots as unknown[]).map((h) => {
      if (typeof h !== 'string' || !HEX_RE.test(h)) return fail(Exit.CHAIN, 'reserve root is not lowercase hex');
      try {
        return uv.decodePublicKey(Buffer.from(h, 'hex'), uv.Kind.SigPublicKey, RESERVE_ROOT_POLICY);
      } catch (e) {
        return fail(Exit.CHAIN, `reserve root cannot be decoded as a 0x0102 key: ${(e as Error).message}`);
      }
    });
    s.reserve = { k: v.reserveK as number, roots: rroots };
  }
  if (!encodeRootSet(s).equals(Buffer.from(bytes))) fail(Exit.CHAIN, 'root set is not canonical');
  return s;
}

// ---- release-key statement -----------------------------------------------------------------

export const KEY_FORMAT = 'uv-release-key/1';
const KEY_KEYS = ['format', 'releaseKey', 'previous', 'issuedAtMs', 'reason'];
const REASONS = ['scheduled', 'compromise', 'suite-migration'] as const;
export type Reason = (typeof REASONS)[number];
export interface KeyStatement { releaseKey: PublicKey; previous?: PublicKey; issuedAtMs: number; reason: Reason }

export function encodeKeyStatement(s: KeyStatement): Buffer {
  const isRelease = (k: PublicKey) => k.kind === uv.Kind.SigPublicKey && isReleaseSuite(k.suite);
  if (!isRelease(s.releaseKey)) fail(Exit.CHAIN, 'certified key is not a 0x0102 or reserve 0x0104 signature key');
  if (s.previous !== undefined && !isRelease(s.previous)) fail(Exit.CHAIN, 'previous key is not a 0x0102 or reserve 0x0104 signature key');
  if (!Number.isSafeInteger(s.issuedAtMs) || s.issuedAtMs < 0) fail(Exit.CHAIN, 'issuedAtMs');
  if (!REASONS.includes(s.reason)) fail(Exit.CHAIN, 'reason');
  return Buffer.from(JSON.stringify({
    format: KEY_FORMAT, releaseKey: hex(uv.encodePublicKey(s.releaseKey)),
    previous: s.previous ? hex(uv.encodePublicKey(s.previous)) : '', issuedAtMs: s.issuedAtMs, reason: s.reason,
  }), 'utf8');
}

export function parseKeyStatement(bytes: Uint8Array): KeyStatement {
  const v = strictObject(bytes, KEY_KEYS, Exit.CHAIN, 'release-key statement', MAX_FIELD);
  if (v.format !== KEY_FORMAT) fail(Exit.CHAIN, 'release-key statement format');
  const key = (h: unknown, what: string): PublicKey => {
    if (typeof h !== 'string' || !HEX_RE.test(h)) return fail(Exit.CHAIN, `${what} is not lowercase hex`);
    try {
      return uv.decodePublicKey(Buffer.from(h, 'hex'), uv.Kind.SigPublicKey, RELEASE_POLICY);
    } catch (e) {
      return fail(Exit.CHAIN, `${what} is not a 0x0102 or reserve 0x0104 key: ${(e as Error).message}`);
    }
  };
  const s: KeyStatement = {
    releaseKey: key(v.releaseKey, 'releaseKey'),
    previous: v.previous === '' ? undefined : key(v.previous, 'previous'),
    issuedAtMs: v.issuedAtMs as number,
    reason: v.reason as Reason,
  };
  if (!encodeKeyStatement(s).equals(Buffer.from(bytes))) fail(Exit.CHAIN, 'release-key statement is not canonical');
  return s;
}

// ---- bundles: one statement plus independent root signatures -------------------------------
//   "UVRB" | u8 1 | u8 type (1 release-key statement, 2 root-set update) | u32 len | statement
//   | (type 1 only) u32 len | proof of possession | u16 count | count x (u32 len | UV-PQ signature object)
// All integers big-endian; each field at most 64 KiB, at most 64 signatures, nothing after the last one.

export const BundleType = { ReleaseKey: 1, RootSet: 2 } as const;
export type BundleTypeId = (typeof BundleType)[keyof typeof BundleType];
export interface Bundle { type: BundleTypeId; statement: Buffer; pop: Buffer; signatures: Buffer[] }
const BUNDLE_MAGIC = Buffer.from('UVRB', 'ascii');

export function encodeBundle(b: Bundle): Buffer {
  if (b.signatures.length > MAX_BUNDLE_SIGS) fail(Exit.USAGE, 'too many signatures');
  const u32 = (n: number) => { const x = Buffer.alloc(4); x.writeUInt32BE(n); return x; };
  const parts = [BUNDLE_MAGIC, Buffer.from([1, b.type]), u32(b.statement.length), b.statement];
  if (b.type === BundleType.ReleaseKey) parts.push(u32(b.pop.length), b.pop);
  const cnt = Buffer.alloc(2);
  cnt.writeUInt16BE(b.signatures.length);
  parts.push(cnt);
  for (const s of b.signatures) parts.push(u32(s.length), s);
  return Buffer.concat(parts);
}

export function parseBundle(buf: Uint8Array, type: BundleTypeId): Bundle {
  const b = Buffer.from(buf);
  let off = 0;
  const need = (n: number) => { if (off + n > b.length) fail(Exit.CHAIN, 'bundle truncated'); };
  const field = (): Buffer => {
    need(4);
    const n = b.readUInt32BE(off);
    off += 4;
    if (n > MAX_FIELD) fail(Exit.CHAIN, 'bundle field too large');
    need(n);
    const v = b.subarray(off, off + n);
    off += n;
    return v;
  };
  need(6);
  if (!b.subarray(0, 4).equals(BUNDLE_MAGIC) || b[4] !== 1) fail(Exit.CHAIN, 'not a UV release bundle');
  if (b[5] !== type) fail(Exit.CHAIN, type === BundleType.ReleaseKey ? 'not a release-key statement' : 'not a root-set update');
  off = 6;
  const statement = field();
  const pop = type === BundleType.ReleaseKey ? field() : Buffer.alloc(0);
  need(2);
  const count = b.readUInt16BE(off);
  off += 2;
  if (count > MAX_BUNDLE_SIGS) fail(Exit.CHAIN, 'too many signatures in bundle');
  const signatures: Buffer[] = [];
  for (let i = 0; i < count; i++) signatures.push(field());
  if (off !== b.length) fail(Exit.CHAIN, 'trailing bytes after bundle');
  return { type, statement, pop, signatures };
}

const bundleType = (buf: Uint8Array): BundleTypeId => {
  const t = buf[5];
  if (buf.length < 6 || (t !== BundleType.ReleaseKey && t !== BundleType.RootSet)) return fail(Exit.USAGE, 'not a UV release bundle');
  return t as BundleTypeId;
};
const contextOf = (t: BundleTypeId) => (t === BundleType.ReleaseKey ? KEY_CONTEXT : ROOTSET_CONTEXT);

/**
 * Number of DISTINCT roots of `set` that validly signed `statement` under `context`. A signature that does not
 * parse, names an unknown root, repeats an already counted root, or has another context does not count.
 */
export function countQuorum(set: RootSet, context: string, statement: Uint8Array, signatures: Uint8Array[]): number {
  return countIn(set.roots, ROOT_POLICY, context, statement, signatures);
}

/** As countQuorum, over the reserve roots (0x0102); 0 for a set without a reserve root suite. */
export function countReserveQuorum(set: RootSet, context: string, statement: Uint8Array, signatures: Uint8Array[]): number {
  return set.reserve ? countIn(set.reserve.roots, RESERVE_ROOT_POLICY, context, statement, signatures) : 0;
}

/** The mode an accepted revocation puts a verifier in; both root suites revoked is refused. Same as Rust root_mode. */
export function rootMode(accepted: { sequence: number; sig: number[] } | undefined): RootMode {
  if (!accepted || !accepted.sig.includes(ROOT_SUITE)) return 'primary';
  if (accepted.sig.includes(RESERVE_ROOT_SUITE)) {
    fail(Exit.CHAIN, `root suite 0x0104 and reserve root suite 0x0102 are both revoked (revocation sequence ${accepted.sequence}): no release verifies; recovery is a re-install or re-pin outside the updater (runbook section F)`);
  }
  return 'reserve';
}

/** [valid distinct signers, required, who] for the roots that decide in `mode`. Same as Rust mode_quorum. */
export function modeQuorum(set: RootSet, mode: RootMode, context: string, statement: Uint8Array, signatures: Uint8Array[]): [number, number, string] {
  if (mode === 'primary') return [countQuorum(set, context, statement, signatures), set.k, 'roots'];
  if (!set.reserve) {
    return fail(Exit.CHAIN, `root suite 0x0104 is revoked and root set ${set.version} has no reserve root suite: nothing can sign; recovery is a re-install or re-pin outside the updater (runbook section F)`);
  }
  return [countReserveQuorum(set, context, statement, signatures), set.reserve.k, 'reserve roots (0x0102)'];
}

function countIn(roots: PublicKey[], policy: Policy, context: string, statement: Uint8Array, signatures: Uint8Array[]): number {
  const counted = new Set<string>();
  for (const s of signatures) {
    let kid: string;
    let suite: number;
    try {
      const p = uv.parseSignature(s, policy);
      kid = p.kid.toString('hex');
      suite = p.suite;
    } catch {
      continue;
    }
    if (counted.has(kid)) continue;
    // Matched by kid AND suite (Lab R5-2, same rule as verifyQuorum and Rust count_quorum).
    const root = roots.find((r) => r.kid.toString('hex') === kid && r.suite === suite);
    if (!root) continue;
    let ok = false;
    try {
      ok = uv.verify(root, context, statement, s, policy);
    } catch {
      ok = false;
    }
    if (ok) counted.add(kid);
  }
  return counted.size;
}

/** Applies root-set updates in order; each needs k distinct roots of the current set and version + 1. */
export function applyRootUpdates(pinned: RootSet, updates: Uint8Array[], mode: RootMode = 'primary'): RootSet {
  if (updates.length > MAX_UPDATES) fail(Exit.CHAIN, 'too many root-set updates');
  let cur = pinned;
  for (const u of updates) {
    const b = parseBundle(u, BundleType.RootSet);
    const next = parseRootSet(b.statement);
    if (next.version !== cur.version + 1) fail(Exit.CHAIN, `root-set update to version ${next.version} does not follow version ${cur.version}`);
    const [n, need, who] = modeQuorum(cur, mode, ROOTSET_CONTEXT, b.statement, b.signatures);
    if (n < need) fail(Exit.QUORUM, `root quorum not met for root set ${next.version}: ${n} of ${need} required ${who} of set ${cur.version}`);
    cur = next;
  }
  return cur;
}

/** Verifies a release-key statement against the effective root set and returns the certified key. */
export function verifyChain(set: RootSet, cert: Uint8Array, releasePolicy: Policy = RELEASE_POLICY, mode: RootMode = 'primary'): { releaseKey: PublicKey; issuedAtMs: bigint } {
  const b = parseBundle(cert, BundleType.ReleaseKey);
  const st = parseKeyStatement(b.statement);
  if (!releasePolicy.sig.includes(st.releaseKey.suite)) {
    fail(Exit.CHAIN, `release key suite 0x${st.releaseKey.suite.toString(16).padStart(4, '0')} is revoked; certify a release key in a suite that is not revoked (reserve 0x0104)`);
  }
  if ([...set.roots, ...(set.reserve?.roots ?? [])].some((r) => r.kid.equals(st.releaseKey.kid))) fail(Exit.CHAIN, 'a root key cannot be the release key');
  let pop = false;
  try {
    pop = uv.verify(st.releaseKey, POP_CONTEXT, b.statement, b.pop, releasePolicy);
  } catch {
    pop = false;
  }
  if (!pop) fail(Exit.CHAIN, 'release key has no valid proof of possession');
  const [n, need, who] = modeQuorum(set, mode, KEY_CONTEXT, b.statement, b.signatures);
  if (n < need) fail(Exit.QUORUM, `root quorum not met: ${n} of ${need} required ${who} of set ${set.version} signed the release key`);
  return { releaseKey: st.releaseKey, issuedAtMs: BigInt(st.issuedAtMs) };
}

// ---- creating statements (offline) ---------------------------------------------------------

export function generateRole(role: 'root' | 'release' | 'reserve' | 'reserve-root'): SecretKey {
  return uv.generateSigKey(role === 'root' ? ROOT_SUITE : role === 'reserve' ? RESERVE_RELEASE_SUITE : role === 'reserve-root' ? RESERVE_ROOT_SUITE : RELEASE_SUITE);
}

/** Release-key holder: statement + proof of possession, no root signature yet. */
export function requestReleaseKey(args: { release: SecretKey; previous?: PublicKey; reason?: Reason; issuedAtMs?: number }): Buffer {
  if (!isReleaseSuite(args.release.suite)) fail(Exit.USAGE, 'release key must be suite 0x0102 (or the reserve 0x0104)');
  const statement = encodeKeyStatement({
    releaseKey: args.release.publicKey, previous: args.previous, issuedAtMs: args.issuedAtMs ?? Date.now(), reason: args.reason ?? 'scheduled',
  });
  return encodeBundle({ type: BundleType.ReleaseKey, statement, pop: uv.sign(args.release, POP_CONTEXT, statement), signatures: [] });
}

/** New root set wrapped for co-signing by the current set's roots. */
export function requestRootSetUpdate(newSet: Uint8Array): Buffer {
  parseRootSet(newSet);
  return encodeBundle({ type: BundleType.RootSet, statement: Buffer.from(newSet), pop: Buffer.alloc(0), signatures: [] });
}

/** One root adds its signature (same statement bytes, fixed context). Refuses a second signature by the same root. */
export function cosign(bundle: Uint8Array, root: SecretKey): Buffer {
  if (root.suite !== ROOT_SUITE && root.suite !== RESERVE_ROOT_SUITE) fail(Exit.USAGE, 'root key must be suite 0x0104 (or a reserve root, 0x0102)');
  const b = parseBundle(bundle, bundleType(bundle));
  if (b.type === BundleType.ReleaseKey) {
    const st = parseKeyStatement(b.statement);
    if (!uv.verify(st.releaseKey, POP_CONTEXT, b.statement, b.pop, RELEASE_POLICY)) fail(Exit.CHAIN, 'release key has no valid proof of possession');
  } else {
    parseRootSet(b.statement);
  }
  for (const s of b.signatures) {
    if (uv.parseSignature(s, ANY_ROOT_POLICY).kid.equals(root.publicKey.kid)) fail(Exit.USAGE, 'this root already signed this statement');
  }
  const sig = uv.sign(root, contextOf(b.type), b.statement);
  return encodeBundle({ ...b, signatures: [...b.signatures, sig] });
}

/** Unions the signatures of copies of one statement (one signature per root). */
export function mergeBundles(bundles: Uint8Array[]): Buffer {
  if (bundles.length === 0) fail(Exit.USAGE, 'nothing to merge');
  const t = bundleType(bundles[0]);
  const parsed = bundles.map((x) => parseBundle(x, t));
  const first = parsed[0];
  const byKid = new Map<string, Buffer>();
  for (const p of parsed) {
    if (!p.statement.equals(first.statement) || !p.pop.equals(first.pop)) fail(Exit.USAGE, 'bundles are not copies of the same statement');
    for (const s of p.signatures) {
      const kid = uv.parseSignature(s, ANY_ROOT_POLICY).kid.toString('hex');
      if (!byKid.has(kid)) byKid.set(kid, s);
    }
  }
  return encodeBundle({ ...first, signatures: [...byKid.values()] });
}

/** Convenience for tests and single-machine LAB use: request + one signature per given root. */
export function certifyReleaseKey(args: { roots: SecretKey[]; release: SecretKey; previous?: PublicKey; reason?: Reason; issuedAtMs?: number }): Buffer {
  let b = requestReleaseKey(args);
  for (const r of args.roots) b = cosign(b, r);
  return b;
}

export function signRootSetUpdate(newSet: Uint8Array, roots: SecretKey[]): Buffer {
  let b = requestRootSetUpdate(newSet);
  for (const r of roots) b = cosign(b, r);
  return b;
}

export function signManifest(release: SecretKey, manifestBytes: Uint8Array): Buffer {
  if (!isReleaseSuite(release.suite)) fail(Exit.USAGE, 'release key must be suite 0x0102 (or the reserve 0x0104)');
  const sig = uv.sign(release, MANIFEST_CONTEXT, manifestBytes);
  if (!uv.verify(release.publicKey, MANIFEST_CONTEXT, manifestBytes, sig, RELEASE_POLICY)) fail(Exit.SIGNATURE, 'self-check of the new signature failed');
  return sig;
}

// ---- state (anti-rollback) -----------------------------------------------------------------

export interface ReleaseState {
  format: 'uv-release-state/1';
  /** Newest release-key statement seen (decimal ms); older statements are refused. */
  certIssuedAtMs: string;
  /** Newest root-set version seen; older sets are refused. Absent in preview.8 state files (= 0). */
  rootSetVersion: number;
  /**
   * SHA-256 (hex) of the canonical root set seen at rootSetVersion. Absent in older state files; once present,
   * a different set under the same version is a fork and is refused (pre-audit 2026-12-29, release F1).
   */
  rootSetSha256?: string;
  channels: Record<string, { sequence: number; manifestSha256: string }>;
}

function readState(path: string): ReleaseState {
  if (!existsSync(path)) return { format: 'uv-release-state/1', certIssuedAtMs: '0', rootSetVersion: 0, rootSetSha256: undefined, channels: {} };
  const corrupt = () => fail(Exit.USAGE, 'state file is corrupt (refusing to treat it as empty)');
  let s: ReleaseState;
  try {
    s = JSON.parse(readFileSync(path, 'utf8')) as ReleaseState;
  } catch {
    return corrupt();
  }
  const okEntry = (e: { sequence: number; manifestSha256: string }) =>
    typeof e === 'object' && e !== null && !Array.isArray(e) && Number.isSafeInteger(e.sequence) && e.sequence >= 1 &&
    typeof e.manifestSha256 === 'string' && /^[0-9a-f]{64}$/.test(e.manifestSha256);
  if (typeof s !== 'object' || s === null || Array.isArray(s) || s.format !== 'uv-release-state/1' ||
    typeof s.certIssuedAtMs !== 'string' || !/^\d{1,20}$/.test(s.certIssuedAtMs) ||
    (s.rootSetVersion !== undefined && (!Number.isSafeInteger(s.rootSetVersion) || s.rootSetVersion < 0)) ||
    (s.rootSetSha256 !== undefined && (typeof s.rootSetSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(s.rootSetSha256))) ||
    typeof s.channels !== 'object' || s.channels === null || Array.isArray(s.channels) || !Object.values(s.channels).every(okEntry)) {
    corrupt();
  }
  return {
    format: s.format, certIssuedAtMs: s.certIssuedAtMs, rootSetVersion: s.rootSetVersion ?? 0, rootSetSha256: s.rootSetSha256,
    channels: Object.fromEntries(Object.entries(s.channels).map(([k, e]) => [k, { sequence: e.sequence, manifestSha256: e.manifestSha256 }])),
  };
}

/** Fixed field order and 2-space indentation; the Rust verifier writes byte-identical files. */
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
  rootSet: Uint8Array; // pinned root set (canonical JSON)
  rootUpdates?: Uint8Array[]; // root-set updates, oldest first
  cert: Uint8Array;
  manifest: Uint8Array;
  signature: Uint8Array;
  dir: string;
  statePath: string;
  product: string;
  channel: string;
  maxAgeDays?: number;
  /**
   * Smallest root quorum k this verifier accepts (default 1). The CLI defaults to 2, so a production updater refuses
   * a root set where a single root key can certify release keys; `--min-quorum 1` is for LAB sets only.
   */
  minQuorum?: number;
  nowMs?: number;
  /**
   * The verifier's accepted suite revocation (Lab R8-1): the state stored after `verifyRevocation` succeeded;
   * required (also checked at run time), so a caller cannot forget it. An empty state ({ sequence: 0 }, no statement)
   * is refused (Lab R8-13): a fresh install first accepts the current signed statement ("baseline" before any
   * revocation). Revoked suites are removed from the root and release policies first (after 0x0102: the reserve
   * 0x0104; after 0x0104: nothing verifies). The stored statement is the verifier's own
   * state (like statePath): parsed and checked for consistency here, not re-verified.
   */
  revocation: RevocationState;
}
export interface VerifyResult { exit: ExitCode; message: string; manifest?: Manifest }

/**
 * Order: root set -> root-set updates -> release-key statement (quorum) -> signature over the raw bytes -> parse
 * -> product/channel -> freshness -> state (root-set/key rollback, rollback/replay/not-newer) -> file hashes ->
 * state update. Nothing is parsed before it is authenticated, and the state advances only when every check passed.
 */
export async function verifyRelease(a: VerifyArgs): Promise<VerifyResult> {
  try {
    if (a.maxAgeDays !== undefined && !(Number.isFinite(a.maxAgeDays) && a.maxAgeDays >= 0)) fail(Exit.USAGE, 'max-age-days must be a number >= 0');
    const minQuorum = a.minQuorum ?? 1;
    if (!Number.isSafeInteger(minQuorum) || minQuorum < 1) fail(Exit.USAGE, 'min-quorum must be an integer >= 1');
    const { releasePolicy, mode, sequence: revSeq } = checkNotRevoked(a.revocation);
    const pinned = parseRootSet(a.rootSet);
    if (mode === 'reserve' && !pinned.reserve) {
      fail(Exit.CHAIN, `root suite 0x${ROOT_SUITE.toString(16).padStart(4, '0')} is revoked (revocation sequence ${revSeq}): no release verifies; recovery is a re-install or re-pin outside the updater (runbook section F)`);
    }
    const set = applyRootUpdates(pinned, a.rootUpdates ?? [], mode);
    const [k, nRoots] = mode === 'reserve' ? [set.reserve!.k, set.reserve!.roots.length] : [set.k, set.roots.length];
    if (k < minQuorum) fail(Exit.QUORUM, `root set ${set.version} needs only ${k} of ${nRoots} roots; this verifier requires at least ${minQuorum}`);
    const { releaseKey, issuedAtMs } = verifyChain(set, a.cert, releasePolicy, mode);
    let ok = false;
    try {
      ok = uv.verify(releaseKey, MANIFEST_CONTEXT, a.manifest, a.signature, releasePolicy);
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
    if (set.version < state.rootSetVersion) fail(Exit.KEY_ROLLBACK, `root set ${set.version} older than set ${state.rootSetVersion} already seen`);
    const setDigest = createHash('sha256').update(encodeRootSet(set)).digest('hex');
    if (set.version === state.rootSetVersion && state.rootSetSha256 !== undefined && state.rootSetSha256 !== setDigest) {
      fail(Exit.KEY_ROLLBACK, `root set ${set.version} differs from the set ${set.version} already seen (fork)`);
    }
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
    if (set.version > state.rootSetVersion || state.rootSetSha256 === undefined) {
      state.rootSetVersion = set.version;
      state.rootSetSha256 = setDigest;
    }
    writeState(a.statePath, state);
    return { exit: Exit.OK, message: `OK ${m.product}/${m.channel} ${m.version} sequence ${m.sequence}, ${m.files.length} file(s)`, manifest: m };
  } catch (e) {
    if (e instanceof ReleaseError) return { exit: e.exit, message: e.message };
    return { exit: Exit.USAGE, message: (e as Error).message };
  }
}

/** Lab R8-1: refuses when the accepted revocation removes the root or the release suite; same rules as Rust. */
/** Returns the release policy left after the accepted revocation (Lab R8: the reserve suite stays usable). */
function checkNotRevoked(state: RevocationState | undefined): { releasePolicy: Policy; mode: RootMode; sequence: number } {
  if (state === undefined || state === null || typeof state !== 'object') fail(Exit.USAGE, 'revocation state is required (the signed statement this verifier accepted; R8-13)');
  // Lab R8-11: {}, { sequence: NaN }, [] and other malformed states are refused, not read as "none accepted".
  try {
    checkRevocationState(state);
  } catch (e) {
    const m = (e as Error).message;
    // A sequence without a statement is an inconsistent state (CHAIN, as in Rust); a wrong shape is a usage error.
    return fail(m.startsWith('state has an accepted sequence') ? Exit.CHAIN : Exit.USAGE, `revocation ${m}`);
  }
  // Lab R8-13: no "none accepted": a fresh install first accepts the current signed statement (a "baseline" before
  // any revocation; the installer ships one), so it cannot start on a stale empty state.
  if (!state.statement) return fail(Exit.CHAIN, 'no revocation state: accept the current signed revocation statement (verifyRevocation) before verifying a release (R8-13)');
  let r;
  try {
    r = parseRevocation(state.statement);
  } catch (e) {
    return fail(Exit.CHAIN, `revocation: ${(e as Error).message}`);
  }
  if (r.sequence !== state.sequence) fail(Exit.CHAIN, 'revocation state has a statement whose sequence differs from the accepted sequence');
  // 0x0104 revoked: reserve mode (verifyRelease refuses it when the root set has no reserve root suite).
  const mode = rootMode(r);
  const releasePolicy = applyRevocation(RELEASE_POLICY, r);
  if (releasePolicy.sig.length === 0) fail(Exit.CHAIN, `release suites 0x0102 and reserve 0x0104 are revoked (revocation sequence ${r.sequence}): no release verifies`);
  return { releasePolicy, mode, sequence: r.sequence };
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
const all = (m: Map<string, string[]>, k: string): string[] => m.get(k) ?? [];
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
  return uv.unprotectSecretKey(readFileSync(path), { passphrase: pass }, uv.Kind.SigSecretKey, KEYFILE_POLICY).key;
}
const loadPublic = (path: string, policy: Policy) => uv.decodePublicKey(readFileSync(path), uv.Kind.SigPublicKey, policy);
const effectiveSet = (m: Map<string, string[]>) =>
  applyRootUpdates(parseRootSet(readFileSync(req(m, 'roots'))), all(m, 'root-update').map((p) => readFileSync(p)));

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  const m = parseArgs(rest);
  switch (cmd) {
    case 'keygen': {
      const role = req(m, 'role');
      if (role !== 'root' && role !== 'release' && role !== 'reserve' && role !== 'reserve-root') fail(Exit.USAGE, '--role root|release|reserve|reserve-root');
      const out = req(m, 'out');
      refuseInsideGitWorkTree(`${out}.uvpqkey`);
      const pass = passphrase(m);
      const sk = generateRole(role as 'root' | 'release' | 'reserve' | 'reserve-root');
      writeFileSync(`${out}.uvpqkey`, uv.protectSecretKey(sk, { passphrase: pass }, `uv-release/${role}`), { flag: 'wx', mode: 0o600 });
      writeFileSync(`${out}.pk`, uv.encodePublicKey(sk.publicKey), { flag: 'wx' });
      console.log(`${role} suite 0x${sk.suite.toString(16).padStart(4, '0')} kid ${sk.publicKey.kid.toString('hex')}`);
      return Exit.OK;
    }
    case 'rootset': {
      const roots = all(m, 'root').map((p) => loadPublic(p, ROOT_POLICY));
      const reserveRoots = all(m, 'reserve-root').map((p) => loadPublic(p, RESERVE_ROOT_POLICY));
      const set = encodeRootSet({ version: Number(req(m, 'version')), k: Number(req(m, 'k')), roots,
        ...(reserveRoots.length ? { reserve: { k: Number(req(m, 'reserve-k')), roots: reserveRoots } } : {}) });
      writeFileSync(req(m, 'out'), set, { flag: 'wx' });
      const s = parseRootSet(set);
      console.log(`root set version ${s.version}: ${s.k} of ${s.roots.length} (${s.roots.map((r) => r.kid.toString('hex')).join(', ')})`);
      return Exit.OK;
    }
    case 'rootset-update': {
      writeFileSync(req(m, 'out'), requestRootSetUpdate(readFileSync(req(m, 'set'))), { flag: 'wx' });
      console.log('root-set update created; co-sign it with k roots of the CURRENT set (certify --in), then merge');
      return Exit.OK;
    }
    case 'certify': {
      const inPath = opt(m, 'in');
      let bundle: Buffer;
      if (inPath !== undefined) {
        bundle = readFileSync(inPath);
      } else {
        const release = loadSecret(req(m, 'release-key'), passphrase(m));
        const prevPath = opt(m, 'previous');
        const reason = (opt(m, 'reason') ?? 'scheduled') as Reason;
        if (!REASONS.includes(reason)) fail(Exit.USAGE, '--reason scheduled|compromise|suite-migration');
        bundle = requestReleaseKey({ release, previous: prevPath ? loadPublic(prevPath, RELEASE_POLICY) : undefined, reason });
      }
      const rootPath = opt(m, 'root-key');
      if (rootPath !== undefined) bundle = cosign(bundle, loadSecret(rootPath, passphrase(m, 'root-')));
      else if (inPath !== undefined) fail(Exit.USAGE, '--in needs --root-key');
      writeFileSync(req(m, 'out'), bundle, { flag: 'wx' });
      const b = parseBundle(bundle, bundleType(bundle));
      console.log(`${b.type === BundleType.ReleaseKey ? 'release-key statement' : 'root-set update'}: ${b.signatures.length} root signature(s) (${bundle.length} bytes)`);
      return Exit.OK;
    }
    case 'merge': {
      const merged = mergeBundles(all(m, 'in').map((p) => readFileSync(p)));
      writeFileSync(req(m, 'out'), merged, { flag: 'wx' });
      console.log(`merged: ${parseBundle(merged, bundleType(merged)).signatures.length} distinct root signature(s)`);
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
      // Self-check: the release key must be the one a root quorum certified, or every verifier would refuse it.
      if (!verifyChain(effectiveSet(m), cert).releaseKey.kid.equals(release.publicKey.kid)) fail(Exit.CHAIN, '--cert does not certify --key');
      const sig = signManifest(release, bytes);
      writeFileSync(out, bytes, { flag: 'wx' });
      writeFileSync(`${out}.uvpqsig`, sig, { flag: 'wx' });
      console.log(`signed ${manifest.product}/${manifest.channel} ${manifest.version} sequence ${sequence}: ${manifest.files.length} file(s), manifest ${bytes.length} bytes, signature ${sig.length} bytes`);
      return Exit.OK;
    }
    case 'verify': {
      const manifestPath = req(m, 'manifest');
      const maxAge = opt(m, 'max-age-days');
      const minQ = opt(m, 'min-quorum');
      // Lab R8-1: required; the statement this verifier accepted earlier, as stored. "none" = none accepted, which
      // verify refuses (CHAIN, Lab R8-13); kept so the refusal is explicit rather than a usage error.
      const revArg = req(m, 'revocation');
      let revocation: RevocationState = { sequence: 0 };
      if (revArg !== 'none') {
        const statement = readFileSync(revArg);
        let seq: number;
        try {
          seq = parseRevocation(statement).sequence;
        } catch (e) {
          return fail(Exit.USAGE, `--revocation: ${(e as Error).message}`);
        }
        revocation = { sequence: seq, statement };
      }
      const r = await verifyRelease({
        rootSet: readFileSync(req(m, 'roots')),
        rootUpdates: all(m, 'root-update').map((p) => readFileSync(p)),
        cert: readFileSync(req(m, 'cert')),
        manifest: readFileSync(manifestPath),
        signature: readFileSync(opt(m, 'sig') ?? `${manifestPath}.uvpqsig`),
        dir: req(m, 'dir'),
        statePath: req(m, 'state'),
        product: req(m, 'product'),
        channel: req(m, 'channel'),
        // plain decimal only ("90", "0.5"); anything else is a usage error, in both implementations
        maxAgeDays: maxAge === undefined ? undefined : (/^\d{1,9}(\.\d{1,9})?$/.test(maxAge) ? Number(maxAge) : NaN),
        // CLI default 2: a single root key must not be able to certify release keys outside a LAB
        minQuorum: minQ === undefined ? 2 : (/^[1-9]\d{0,2}$/.test(minQ) ? Number(minQ) : NaN),
        revocation,
      });
      (r.exit === Exit.OK ? console.log : console.error)(r.message);
      return r.exit;
    }
    default:
      return fail(Exit.USAGE, 'usage: release-sign.ts keygen|rootset|rootset-update|certify|merge|sign|verify ... (see header of tools/release-sign.ts)');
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
