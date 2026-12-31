// Signed suite revocation (deny-list) for UV-PQ verifiers: AI Threat Defense R5, 2026-12-15.
//
// A revocation is a canonical JSON statement signed by k distinct roots of the pinned release root set (the same
// SLH-DSA-256s + Ed25519 quorum that certifies release keys). A verifier that accepts it removes the listed suites
// from every Policy it uses (`applyRevocation`). Objects made with a revoked suite then fail with POLICY, exactly as
// if the suite had never been allowed. Fail-closed rules:
//   - the sequence number is monotonic: a verifier stores the highest sequence it accepted and refuses anything lower
//     (rollback) or a different statement with the same sequence (equivocation);
//   - revocations are cumulative: statement n must list every suite statement n-1 listed (no silent un-revoke);
//   - restore rule (Lab R8-9): a suite comes back only through a statement with reason "restore", signed by the
//     quorum of a NEWER root set than the accepted statement was made under (a root ceremony). It lists the suites
//     that stay revoked (it may list none). A root-set rotation by itself restores nothing (R8-3): the accepted state
//     keeps applying until a newer statement is accepted. "restore" within the same root set is refused, and a
//     statement for an older root set than the accepted one is a rollback;
//   - unknown keys, non-canonical bytes, unknown suite ids, too few valid root signatures: refused;
//   - revoking the root suite itself is allowed (the statement is still checked under the current roots). Release
//     verification (release-sign.ts verifyRelease / Rust verify_release, which take the accepted state as a required
//     argument, Lab R8-1) then refuses every release: each policy holds one suite today, so the way back is a software
//     update that adds another root suite plus a root-set rotation to it. That is the intended fail-closed outcome.
//     That update is itself a release, which the installed verifier refuses: recovery is an installation outside the
//     updater (re-install / re-pin). Never drill 0x0102 or 0x0104 on installed products.
//     Later revocation statements stay verifiable under the current roots, so revocations remain cumulative. Revoking
//     the release suite likewise refuses every release until a software update adds another release suite.
// Lab R8-13 (2026-12-31): every statement lists the FULL set of suites revoked at its sequence (a restore lists those
// still revoked), so a fresh install learns the current state from the latest statement alone, whatever its reason.
// Reason "baseline" is a signed state that may list no suites (cumulative like the others). Release verification
// refuses an empty state: a product holds a signed statement (the installer ships the current one) before it verifies.
// Lab R8-14: verifyRevocationChain reaches a newer root set only through signed root-set updates from the pinned one.
// Drill: tools/suite-drill.ts. Nothing here claims a suite is broken; reason "drill" exists for rehearsals.
import * as uv from '../src/index.ts';
import type { Policy } from '../src/index.ts';
import { applyRootUpdates, countReserveQuorum, modeQuorum, parseRootSet, rootMode } from './release-sign.ts';
import type { RootSet } from './release-sign.ts';

export const REVOCATION_CONTEXT = 'uv-release/suite-revocation';
export const REVOCATION_FORMAT = 'uv-suite-revocation/1';
const KEYS = ['format', 'rootSetVersion', 'sequence', 'issuedAtMs', 'reason', 'kem', 'sig', 'aead'];
const REASONS = ['break', 'weakness', 'drill', 'restore', 'baseline'] as const;
export type RevocationReason = (typeof REASONS)[number];
const MAX_STATEMENT = 16 * 1024;
const MAX_SIGS = 64;

export interface SuiteRevocation {
  rootSetVersion: number;
  sequence: number;
  issuedAtMs: number;
  reason: RevocationReason;
  kem: number[];
  sig: number[];
  aead: number[];
}

export class RevocationError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = 'RevocationError';
  }
}
const fail = (m: string): never => { throw new RevocationError(m); };

const KNOWN = {
  kem: new Set<number>(Object.values(uv.KemSuite)),
  sig: new Set<number>(Object.values(uv.SigSuite)),
  aead: new Set<number>(Object.values(uv.AeadSuite)),
};

function suiteList(v: unknown, kind: 'kem' | 'sig' | 'aead'): number[] {
  if (!Array.isArray(v) || v.length > 64) return fail(`${kind} must be an array of at most 64 suite ids`);
  const out = v.map((x) => {
    if (!Number.isSafeInteger(x) || !KNOWN[kind].has(x as number)) return fail(`unknown ${kind} suite ${String(x)}`);
    return x as number;
  });
  for (let i = 1; i < out.length; i++) if (out[i] <= out[i - 1]) fail(`${kind} suites must be strictly ascending`);
  return out;
}

/** Canonical encoding: fixed key order, suites ascending and distinct. */
export function encodeRevocation(r: SuiteRevocation): Buffer {
  for (const k of ['rootSetVersion', 'sequence', 'issuedAtMs'] as const) {
    if (!Number.isSafeInteger(r[k]) || r[k] < 1) fail(`${k} must be a positive integer`);
  }
  if (!REASONS.includes(r.reason)) fail('reason');
  const kem = suiteList(r.kem, 'kem');
  const sig = suiteList(r.sig, 'sig');
  const aead = suiteList(r.aead, 'aead');
  if (kem.length + sig.length + aead.length === 0 && r.reason !== 'restore' && r.reason !== 'baseline') fail('a revocation must list at least one suite');
  return Buffer.from(JSON.stringify({
    format: REVOCATION_FORMAT, rootSetVersion: r.rootSetVersion, sequence: r.sequence, issuedAtMs: r.issuedAtMs,
    reason: r.reason, kem, sig, aead,
  }), 'utf8');
}

export function parseRevocation(bytes: Uint8Array): SuiteRevocation {
  if (bytes.length > MAX_STATEMENT) fail('statement too large');
  let v: Record<string, unknown>;
  try {
    v = JSON.parse(Buffer.from(bytes).toString('utf8'));
  } catch {
    return fail('statement is not JSON');
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) fail('statement is not an object');
  const keys = Object.keys(v);
  if (keys.length !== KEYS.length || keys.some((k, i) => k !== KEYS[i])) fail('statement keys');
  if (v.format !== REVOCATION_FORMAT) fail('statement format');
  const r: SuiteRevocation = {
    rootSetVersion: v.rootSetVersion as number, sequence: v.sequence as number, issuedAtMs: v.issuedAtMs as number,
    reason: v.reason as RevocationReason, kem: v.kem as number[], sig: v.sig as number[], aead: v.aead as number[],
  };
  if (!encodeRevocation(r).equals(Buffer.from(bytes))) fail('statement is not canonical');
  return r;
}

/** One root's signature over a statement (offline ceremony; k of them are needed). */
export function signRevocation(root: uv.SecretKey, statement: Uint8Array): Buffer {
  parseRevocation(statement);
  return uv.sign(root, REVOCATION_CONTEXT, statement);
}

export interface RevocationState {
  /** Highest accepted sequence (0 = none) and the exact statement accepted at that sequence. */
  sequence: number;
  statement?: Buffer;
}

/**
 * Verifies a revocation against the pinned root set and the verifier's stored state. Returns the parsed revocation;
 * the caller stores { sequence, statement } before applying it. Same sequence + same bytes = idempotent replay.
 * The no-un-revoke check uses the statement in `state` (Lab R28-2: no optional parameter that a caller can forget);
 * a state with a sequence but no statement is refused.
 */
/**
 * Lab R8-11: a state is { sequence: safe integer >= 0, statement?: bytes }. Anything else ({}, NaN, an array, a
 * negative or fractional sequence, a non-byte statement) is refused, as Rust's types refuse it.
 */
export function checkRevocationState(state: unknown): asserts state is RevocationState {
  if (state === null || typeof state !== 'object' || Array.isArray(state)) fail('state has an invalid shape: expected { sequence, statement? }');
  const st = state as { sequence?: unknown; statement?: unknown };
  if (!Number.isSafeInteger(st.sequence) || (st.sequence as number) < 0) fail('state has an invalid sequence: expected a safe integer >= 0');
  if (st.statement !== undefined && !(st.statement instanceof Uint8Array)) fail('state has an invalid statement: expected bytes');
  if (st.statement === undefined && st.sequence !== 0) fail('state has an accepted sequence but no statement');
}

export function verifyRevocation(rootSetBytes: Uint8Array, statement: Uint8Array, signatures: Uint8Array[], state: RevocationState): SuiteRevocation {
  checkRevocationState(state);
  if (signatures.length > MAX_SIGS) fail('too many signatures');
  return verifyUnder(parseRootSet(rootSetBytes), statement, signatures, state);
}

/**
 * Lab R8-14: as verifyRevocation, but the root set is the INSTALLED (pinned) set plus root-set update bundles (oldest
 * first), each signed by k roots of the set before it (applyRootUpdates; a failed update throws ReleaseError CHAIN or
 * QUORUM). A caller cannot hand in a newer root set it made itself. Same as Rust verify_revocation_chain.
 */
export function verifyRevocationChain(pinned: Uint8Array, updates: Uint8Array[], statement: Uint8Array, signatures: Uint8Array[], state: RevocationState): SuiteRevocation {
  checkRevocationState(state);
  if (signatures.length > MAX_SIGS) fail('too many signatures');
  // In reserve mode (0x0104 revoked by the accepted statement) the updates are signed by the reserve roots; a pinned
  // set without a reserve root suite keeps counting its 0x0104 roots, as before.
  const previous = state.statement ? parseRevocation(state.statement) : undefined;
  const set = parseRootSet(pinned);
  const mode = set.reserve ? rootModeOrFail(previous) : 'primary';
  return verifyUnder(applyRootUpdates(set, updates, mode), statement, signatures, state);
}

function verifyUnder(set: RootSet, statement: Uint8Array, signatures: Uint8Array[], state: RevocationState): SuiteRevocation {
  const r = parseRevocation(statement);
  if (r.rootSetVersion !== set.version) fail(`statement is for root set ${r.rootSetVersion}, pinned is ${set.version}`);
  if (r.sequence < state.sequence) fail(`rollback: sequence ${r.sequence} < accepted ${state.sequence}`);
  if (r.sequence === state.sequence && !(state.statement && Buffer.from(state.statement).equals(Buffer.from(statement)))) {
    fail(`equivocation: a different statement with accepted sequence ${r.sequence}`);
  }
  if (state.sequence > 0 && !state.statement) fail('state has an accepted sequence but no statement');
  const previous = state.statement ? parseRevocation(state.statement) : undefined;
  if (previous && previous.sequence !== state.sequence) fail('state has a statement whose sequence differs from the accepted sequence');
  // Same sequence here means the same bytes (equivocation is refused above): an idempotent replay.
  const replay = r.sequence === state.sequence;
  if (!replay && previous) {
    if (r.rootSetVersion < previous.rootSetVersion) {
      fail(`rollback: root set ${r.rootSetVersion} of this statement is older than root set ${previous.rootSetVersion} of the accepted revocation`);
    }
    if (r.reason !== 'restore') {
      for (const k of ['kem', 'sig', 'aead'] as const) {
        for (const s of previous[k]) {
          if (!r[k].includes(s)) fail(`un-revoke of ${k} suite ${s} needs a restore statement signed under a newer root set than ${previous.rootSetVersion}`);
        }
      }
    } else if (r.rootSetVersion === previous.rootSetVersion) {
      fail(`restore needs a newer root set than ${previous.rootSetVersion} (the set the accepted revocation was made under)`);
    }
  }
  // Lab R8-13: with nothing accepted (a fresh install) the first statement may have any reason, a restore included:
  // every statement lists the full set of suites revoked at its sequence. The floor is the statement the installer ships.
  // Lab R8 item 3: before a revocation of 0x0104 is accepted the 0x0104 roots decide, afterwards the reserve roots
  // alone (a set without a reserve keeps counting its 0x0104 roots, as before). In a set with a reserve root suite,
  // the statement that revokes 0x0104 (the activation) needs BOTH quorums.
  const mode = set.reserve ? rootModeOrFail(previous) : 'primary';
  const [got, need, who] = modeQuorum(set, mode, REVOCATION_CONTEXT, statement, signatures);
  if (got < need) fail(`quorum: ${got} of required ${need} ${who} signatures`);
  const activates = mode === 'primary' && set.reserve !== undefined && r.sig.includes(ROOT_SUITE_ID) && !(previous?.sig.includes(ROOT_SUITE_ID));
  if (activates) {
    const rv = countReserveQuorum(set, REVOCATION_CONTEXT, statement, signatures);
    if (rv < set.reserve!.k) fail(`quorum: revoking root suite 0x0104 activates the reserve root suite and needs both quorums: ${rv} of required ${set.reserve!.k} reserve root (0x0102) signatures`);
  }
  return r;
}

const ROOT_SUITE_ID = 0x0104;
/** rootMode, with its CHAIN ReleaseError turned into a RevocationError (same message), so callers see one error type. */
function rootModeOrFail(previous: SuiteRevocation | undefined) {
  try {
    return rootMode(previous);
  } catch (e) {
    return fail((e as Error).message);
  }
}

/** Removes revoked suites from a policy. A kind left empty refuses every object of that kind (fail closed). */
export function applyRevocation(policy: Policy, r: SuiteRevocation): Policy {
  return Object.freeze({
    kem: Object.freeze(policy.kem.filter((s) => !r.kem.includes(s))),
    sig: Object.freeze(policy.sig.filter((s) => !r.sig.includes(s))),
    aead: Object.freeze(policy.aead.filter((s) => !r.aead.includes(s))),
  });
}
