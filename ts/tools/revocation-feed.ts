// Revocation feed (Lab R8 item 4, 2026-12-31): how a signed suite-revocation statement reaches the products.
//
// The feed is one static file, published wherever the products already fetch updates from. It carries the current
// statement, its root signatures and the root-set updates a product needs to reach the statement's root set from the
// set it has installed. The feed is not trusted: every product verifies it with verifyRevocationChain against its
// INSTALLED root set and its stored state (Lab R8-13/R8-14), so a mirror, a CDN or an attacker on the network can
// only withhold it, never change what a product accepts. Transport (https, a mirror, a file on a USB stick) does not
// matter for integrity; it matters for how fast the statement arrives.
//
//   feed     canonical JSON {"format":"uv-revocation-feed/1","statement":hex,"signatures":[hex],"rootUpdates":[hex]}
//            (fixed key order, no whitespace, lowercase hex), at most 8 MiB.
//
// Product side (the 72-hour path): at start and then on a timer, fetch the feed, call pullFeed with the installed
// root set and the stored statement, store the returned statement atomically BEFORE applying it, then apply it
// (applyRevocation on every Policy; pass it to the release verifier). On a fetch or verify error keep the stored
// state and retry later; never fall back to "no revocation". A fresh install first pulls the statement shipped in its
// installer (R8-13), then the feed.
//
// Commands:
//   pack --statement s.json --sig a.uvpqsig [--sig ...] [--root-update u.uvpqrs ...] --out feed.json
//   pull --feed <file | https://... | http://127.0.0.1...> --roots installed-roots.json --state accepted-statement.json
//        exit 0 accepted a newer statement (stored), 8 unchanged (same statement), 1 feed unreadable or bad arguments,
//        3 / 6 / 7 / 12 as uvpq_revocation_verify (chain, rollback, equivocation, quorum); the stored state is only
//        replaced on exit 0.
import { readFileSync, renameSync, writeFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Exit, ReleaseError } from './release-sign.ts';
import { RevocationError, parseRevocation, verifyRevocationChain, type RevocationState, type SuiteRevocation } from './suite-revocation.ts';

export const FEED_FORMAT = 'uv-revocation-feed/1';
const MAX_FEED = 8 * 1024 * 1024;
const MAX_ITEMS = 64;
const KEYS = ['format', 'statement', 'signatures', 'rootUpdates'];

export interface Feed { statement: Buffer; signatures: Buffer[]; rootUpdates: Buffer[] }

const fail = (m: string): never => { throw new RevocationError(`feed: ${m}`); };
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (v: unknown, what: string): Buffer => {
  if (typeof v !== 'string' || v.length === 0 || v.length % 2 !== 0 || !/^[0-9a-f]+$/.test(v)) return fail(`${what} is not lowercase hex`);
  return Buffer.from(v, 'hex');
};

export function encodeFeed(f: Feed): Buffer {
  if (f.signatures.length > MAX_ITEMS || f.rootUpdates.length > MAX_ITEMS) fail(`at most ${MAX_ITEMS} signatures and ${MAX_ITEMS} root-set updates`);
  parseRevocation(f.statement);
  const out = Buffer.from(JSON.stringify({ format: FEED_FORMAT, statement: hex(f.statement), signatures: f.signatures.map(hex), rootUpdates: f.rootUpdates.map(hex) }), 'utf8');
  if (out.length > MAX_FEED) fail('larger than 8 MiB');
  return out;
}

/** Strict parse: only the canonical bytes of a well-formed feed. Says nothing about trust; pullFeed verifies. */
export function parseFeed(bytes: Uint8Array): Feed {
  if (bytes.length > MAX_FEED) fail('larger than 8 MiB');
  let v: Record<string, unknown>;
  try {
    v = JSON.parse(Buffer.from(bytes).toString('utf8'));
  } catch {
    return fail('not JSON');
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) fail('not an object');
  const keys = Object.keys(v);
  if (keys.length !== KEYS.length || keys.some((k, i) => k !== KEYS[i])) fail('keys');
  if (v.format !== FEED_FORMAT) fail('format');
  const list = (x: unknown, what: string) => {
    if (!Array.isArray(x) || x.length > MAX_ITEMS) return fail(`${what} must be an array of at most ${MAX_ITEMS}`);
    return x.map((e, i) => unhex(e, `${what}[${i}]`));
  };
  const f: Feed = { statement: unhex(v.statement, 'statement'), signatures: list(v.signatures, 'signatures'), rootUpdates: list(v.rootUpdates, 'rootUpdates') };
  if (!encodeFeed(f).equals(Buffer.from(bytes))) fail('not canonical');
  return f;
}

export interface PullResult {
  /** "accepted": a newer statement; store `state.statement` before applying. "unchanged": the stored one again. */
  status: 'accepted' | 'unchanged';
  revocation: SuiteRevocation;
  state: RevocationState;
}

/**
 * Verifies a feed against the INSTALLED root set and the stored statement (undefined = none yet, a fresh install).
 * Throws RevocationError / ReleaseError on anything that does not verify; the caller then keeps its stored state.
 */
export function pullFeed(feedBytes: Uint8Array, installedRootSet: Uint8Array, stored: Uint8Array | undefined): PullResult {
  const f = parseFeed(feedBytes);
  const state: RevocationState = stored ? { sequence: parseRevocation(stored).sequence, statement: Buffer.from(stored) } : { sequence: 0 };
  const revocation = verifyRevocationChain(installedRootSet, f.rootUpdates, f.statement, f.signatures, state);
  const same = state.statement !== undefined && state.statement.equals(f.statement);
  return { status: same ? 'unchanged' : 'accepted', revocation, state: { sequence: revocation.sequence, statement: f.statement } };
}

/** Write-then-rename, so a crash leaves either the old or the new statement, never a torn file. */
export function storeStatement(path: string, statement: Uint8Array): void {
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, statement);
  renameSync(tmp, path);
}

/** Exit code for a pull error, the same classes as uvpq_revocation_verify. */
export function pullExit(e: unknown): number {
  if (e instanceof ReleaseError) return e.exit;
  // Unreadable input (fs error code) or an unreachable feed (fetch TypeError / timeout): keep the state, retry later.
  if (!(e instanceof RevocationError)) return Exit.USAGE;
  const m = (e as Error).message;
  if (m.startsWith('feed:')) return Exit.USAGE;
  if (m.startsWith('quorum')) return Exit.QUORUM;
  if (m.startsWith('rollback')) return Exit.ROLLBACK;
  if (m.startsWith('equivocation')) return Exit.REPLAY;
  return Exit.CHAIN;
}

export async function fetchFeed(src: string): Promise<Buffer> {
  if (/^https?:\/\//.test(src)) {
    const u = new URL(src);
    // The feed is signed, so plain http cannot change what is accepted; it is still refused off-host so that a
    // product configured with http by mistake is noticed (LAB servers on loopback are fine).
    if (u.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)) fail('http is only allowed on loopback; use https');
    const r = await fetch(u, { redirect: 'error', signal: AbortSignal.timeout(30_000) });
    if (!r.ok) fail(`HTTP ${r.status}`);
    const len = Number(r.headers.get('content-length') ?? '0');
    if (len > MAX_FEED) fail('larger than 8 MiB');
    const b = Buffer.from(await r.arrayBuffer());
    if (b.length > MAX_FEED) fail('larger than 8 MiB');
    return b;
  }
  return readFileSync(src);
}

function args(argv: string[]): Map<string, string[]> {
  const m = new Map<string, string[]>();
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i];
    if (!k?.startsWith('--') || argv[i + 1] === undefined) throw new Error(`bad argument ${k}`);
    m.set(k.slice(2), [...(m.get(k.slice(2)) ?? []), argv[i + 1]!]);
  }
  return m;
}

export async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  let m: Map<string, string[]>;
  try {
    m = args(rest);
  } catch (e) {
    console.error((e as Error).message);
    return Exit.USAGE;
  }
  const one = (k: string) => { const v = m.get(k); if (!v || v.length !== 1) throw new Error(`--${k} is required once`); return v[0]!; };
  try {
    if (cmd === 'pack') {
      const f: Feed = {
        statement: readFileSync(one('statement')),
        signatures: (m.get('sig') ?? []).map((p) => readFileSync(p)),
        rootUpdates: (m.get('root-update') ?? []).map((p) => readFileSync(p)),
      };
      writeFileSync(one('out'), encodeFeed(f));
      console.log(`packed feed: statement sequence ${parseRevocation(f.statement).sequence}, ${f.signatures.length} signature(s), ${f.rootUpdates.length} root-set update(s)`);
      return Exit.OK;
    }
    if (cmd === 'pull') {
      const statePath = one('state');
      const stored = existsSync(statePath) ? readFileSync(statePath) : undefined;
      const r = pullFeed(await fetchFeed(one('feed')), readFileSync(one('roots')), stored);
      if (r.status === 'unchanged') {
        console.log(`unchanged: revocation sequence ${r.revocation.sequence}`);
        return Exit.NOT_NEWER;
      }
      storeStatement(statePath, r.state.statement!);
      console.log(`accepted: revocation sequence ${r.revocation.sequence} for root set ${r.revocation.rootSetVersion} (reason ${r.revocation.reason}); revoked kem [${r.revocation.kem}] sig [${r.revocation.sig}] aead [${r.revocation.aead}]`);
      return Exit.OK;
    }
    console.error('usage: revocation-feed.ts pack ... | pull ... (see the header of this file)');
    return Exit.USAGE;
  } catch (e) {
    console.error((e as Error).message);
    return (e as Error).message.startsWith('--') || (e as Error).message.startsWith('bad argument') ? Exit.USAGE : pullExit(e);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then((c) => process.exit(c), (e) => { console.error(e); process.exit(Exit.USAGE); });
}
