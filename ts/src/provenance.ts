// Signed provenance statements (SPEC §7.4), TypeScript reference; byte-identical to rust/uvpq/src/provenance.rs.
// * AI-agent tool calls: hybrid-signed, hash-chained per session ("uvpq-provenance/tool-call").
// * Media / site manifests: content hash, size, publisher, assertions ("uvpq-provenance/media").
// * Log checkpoints (TypeScript only, 2026-12-10): a hybrid signature over the head of an append-only log, e.g. an
//   HMAC hash chain, so the log's history can be checked with a public key ("uvpq-provenance/log-checkpoint").
// * Wallet intents (TypeScript only, 2026-12-10): a hybrid signature over a UV-internal wallet instruction that binds
//   account, wallet, chain, operation, from, to, asset, amount, nonce, validity window, policy and the exact prepared
//   payload ("uv-wallet/intent"). It authorises the instruction inside UV; it does not replace the on-chain signature.
// A statement proves who signed which bytes; it does not prove the content is true or that an agent was not misled.
import { Reader, UvPqError, Writer, contextBytes, decodeUtf8Strict } from './encoding.ts';
import { signInternal, verifyInternal } from './objects.ts';
import type { PublicKey, SecretKey } from './objects.ts';
import { sha512 } from './primitives.ts';
import { DEFAULT_POLICY } from './suites.ts';
import type { Policy } from './suites.ts';

export const TOOL_CALL_CONTEXT = 'uvpq-provenance/tool-call';
export const MEDIA_CONTEXT = 'uvpq-provenance/media';
export const CHECKPOINT_CONTEXT = 'uvpq-provenance/log-checkpoint';
const MAGIC = Buffer.from('UVPQPROV', 'latin1');
const VERSION = 1;
const TYPE_TOOL_CALL = 1;
const TYPE_MEDIA = 2;
const TYPE_CHECKPOINT = 3;
const TYPE_WALLET_INTENT = 4;
const TYPE_SESSION_HEAD = 5;
export const SESSION_HEAD_CONTEXT = 'uvpq-provenance/session-head';
const MAX_ASSERTIONS = 64 * 1024;
/** `prev` of the first statement in a session. */
export const GENESIS: Buffer = Buffer.alloc(64);

export interface ToolCall {
  agent: string;
  session: string;
  seq: bigint;
  tool: string;
  inputHash: Buffer;
  outputHash: Buffer;
  timeMs: bigint;
  /** SHA-512 of the previous signed statement of this session, or GENESIS. */
  prev: Buffer;
}

export interface MediaManifest {
  mediaType: string;
  size: bigint;
  contentHash: Buffer;
  publisher: string;
  issuedMs: bigint;
  /** Free-form, e.g. canonical JSON of C2PA-like assertions. */
  assertions: Buffer;
}

export function toolCall(agent: string, session: string, seq: bigint, tool: string, input: Uint8Array, output: Uint8Array, timeMs: bigint, prev: Uint8Array): ToolCall {
  return { agent, session, seq, tool, inputHash: sha512(input), outputHash: sha512(output), timeMs, prev: Buffer.from(prev) };
}

export function mediaManifest(mediaType: string, content: Uint8Array, publisher: string, issuedMs: bigint, assertions: Uint8Array): MediaManifest {
  return { mediaType, size: BigInt(content.length), contentHash: sha512(content), publisher, issuedMs, assertions: Buffer.from(assertions) };
}

function field(s: string): Buffer {
  const b = contextBytes(s);
  if (b.length === 0) throw new UvPqError('ENCODE', 'empty provenance field');
  return b;
}

function h64(b: Uint8Array, what: string): Buffer {
  if (b.length !== 64) throw new UvPqError('ENCODE', `${what} must be 64 bytes`);
  return Buffer.from(b);
}

function encodeToolCall(t: ToolCall): Buffer {
  return new Writer()
    .raw(MAGIC).u8(VERSION).u8(TYPE_TOOL_CALL)
    .short(field(t.agent)).short(field(t.session)).u64(t.seq).short(field(t.tool))
    .raw(h64(t.inputHash, 'inputHash')).raw(h64(t.outputHash, 'outputHash')).u64(t.timeMs).raw(h64(t.prev, 'prev'))
    .done();
}

function encodeMedia(m: MediaManifest): Buffer {
  if (m.assertions.length > MAX_ASSERTIONS) throw new UvPqError('ENCODE', 'assertions too large');
  return new Writer()
    .raw(MAGIC).u8(VERSION).u8(TYPE_MEDIA)
    .short(field(m.mediaType)).u64(m.size).raw(h64(m.contentHash, 'contentHash')).short(field(m.publisher)).u64(m.issuedMs)
    .bytes(m.assertions)
    .done();
}

function text(b: Buffer): string {
  const s = decodeUtf8Strict(b);
  if (s.length === 0) throw new UvPqError('DECODE', 'empty provenance field');
  return s;
}

function head(r: Reader, ty: number): void {
  if (!r.raw(8).equals(MAGIC)) throw new UvPqError('DECODE', 'not a provenance statement');
  if (r.u8() !== VERSION) throw new UvPqError('VERSION', 'provenance version');
  if (r.u8() !== ty) throw new UvPqError('DECODE', 'wrong provenance statement type');
}

function decodeToolCall(b: Buffer): ToolCall {
  const r = new Reader(b);
  head(r, TYPE_TOOL_CALL);
  const t: ToolCall = {
    agent: text(r.short()), session: text(r.short()), seq: r.u64(), tool: text(r.short()),
    inputHash: r.raw(64), outputHash: r.raw(64), timeMs: r.u64(), prev: r.raw(64),
  };
  r.end();
  return t;
}

function decodeMedia(b: Buffer): MediaManifest {
  const r = new Reader(b);
  head(r, TYPE_MEDIA);
  const m: MediaManifest = {
    mediaType: text(r.short()), size: r.u64(), contentHash: r.raw(64), publisher: text(r.short()), issuedMs: r.u64(),
    assertions: r.bytes(MAX_ASSERTIONS),
  };
  r.end();
  return m;
}

const pack = (stmt: Buffer, sig: Buffer): Buffer => new Writer().bytes(stmt).bytes(sig).done();

function unpack(signed: Uint8Array, signer: PublicKey, context: string, policy: Policy): Buffer {
  const r = new Reader(signed);
  const stmt = r.bytes();
  const sig = r.bytes();
  r.end();
  if (!verifyInternal(signer, context, stmt, sig, policy)) throw new UvPqError('BAD_SIGNATURE', 'provenance signature invalid');
  return stmt;
}

export function signToolCall(signer: SecretKey, t: ToolCall): Buffer {
  const stmt = encodeToolCall(t);
  return pack(stmt, signInternal(signer, TOOL_CALL_CONTEXT, stmt));
}

/** Verifies one statement: signature by `signer`, and that it covers exactly this input and output. */
export function verifyToolCall(signer: PublicKey, signed: Uint8Array, input: Uint8Array, output: Uint8Array, policy: Policy = DEFAULT_POLICY): ToolCall {
  const t = decodeToolCall(unpack(signed, signer, TOOL_CALL_CONTEXT, policy));
  if (!t.inputHash.equals(sha512(input)) || !t.outputHash.equals(sha512(output))) throw new UvPqError('AUTH', 'tool call input/output differ');
  return t;
}

/** Link value for the next statement of the session. */
export const link = (signed: Uint8Array): Buffer => sha512(signed);

/** Verifies a whole session log: signatures, one agent+session, seq 0,1,2,... and the prev chain. */
export function verifyToolCallChain(signer: PublicKey, log: Uint8Array[], policy: Policy = DEFAULT_POLICY): ToolCall[] {
  const out: ToolCall[] = [];
  let prev: Buffer = GENESIS;
  log.forEach((signed, i) => {
    const t = decodeToolCall(unpack(signed, signer, TOOL_CALL_CONTEXT, policy));
    if (t.seq !== BigInt(i) || !t.prev.equals(prev)) throw new UvPqError('DECODE', 'provenance chain broken (missing, inserted or reordered entry)');
    if (out.length > 0 && (t.agent !== out[0].agent || t.session !== out[0].session)) throw new UvPqError('DECODE', 'provenance chain mixes agents or sessions');
    prev = link(signed);
    out.push(t);
  });
  return out;
}

/**
 * Signed head of a session log (SPEC §7.4, Lab R2-1): entry count and the link of the last entry (GENESIS for an
 * empty log); closed marks the final head of a finished session. The prev chain alone does not detect a log cut off
 * at the end; checked against a head it does. An open session gets a new head as it grows; the relying party keeps
 * the highest count it has seen, or requires a closed head.
 */
export interface SessionHead {
  agent: string;
  session: string;
  count: bigint;
  last: Buffer;
  timeMs: bigint;
  closed: boolean;
}

function encodeHead(h: SessionHead): Buffer {
  return new Writer()
    .raw(MAGIC).u8(VERSION).u8(TYPE_SESSION_HEAD)
    .short(field(h.agent)).short(field(h.session)).u64(h.count).raw(h64(h.last, 'last')).u64(h.timeMs).u8(h.closed ? 1 : 0)
    .done();
}

function decodeHead(b: Buffer): SessionHead {
  const r = new Reader(b);
  head(r, TYPE_SESSION_HEAD);
  const agent = text(r.short());
  const session = text(r.short());
  const count = r.u64();
  const last = Buffer.from(r.raw(64));
  const timeMs = r.u64();
  const flag = r.u8();
  if (flag > 1) throw new UvPqError('DECODE', 'session head closed flag');
  r.end();
  return { agent, session, count, last, timeMs, closed: flag === 1 };
}

/** Head for a log the caller has just signed: count = number of entries, last = link of the last one. */
export function sessionHeadFor(log: Uint8Array[], agent: string, session: string, timeMs: bigint, closed: boolean): SessionHead {
  return { agent, session, count: BigInt(log.length), last: log.length ? link(log[log.length - 1]!) : Buffer.from(GENESIS), timeMs, closed };
}

export function signSessionHead(signer: SecretKey, h: SessionHead): Buffer {
  const stmt = encodeHead(h);
  return pack(stmt, signInternal(signer, SESSION_HEAD_CONTEXT, stmt));
}

export function verifySessionHead(signer: PublicKey, signed: Uint8Array, policy: Policy = DEFAULT_POLICY): SessionHead {
  return decodeHead(unpack(signed, signer, SESSION_HEAD_CONTEXT, policy));
}

/** verifyToolCallChain plus the signed head: exactly head.count entries ending in head.last, same agent and session. */
export function verifyToolCallChainWithHead(signer: PublicKey, log: Uint8Array[], signedHead: Uint8Array, policy: Policy = DEFAULT_POLICY): { calls: ToolCall[]; head: SessionHead } {
  const h = verifySessionHead(signer, signedHead, policy);
  const calls = verifyToolCallChain(signer, log, policy);
  if (h.count !== BigInt(log.length)) throw new UvPqError('DECODE', 'provenance log length differs from the signed head (truncated or extended)');
  const end = log.length ? link(log[log.length - 1]!) : Buffer.from(GENESIS);
  if (!end.equals(h.last)) throw new UvPqError('DECODE', 'provenance log does not end in the signed head');
  if (calls.length && (calls[0]!.agent !== h.agent || calls[0]!.session !== h.session)) throw new UvPqError('DECODE', 'provenance head is for another agent or session');
  return { calls, head: h };
}

/** What a relying party stores per session to keep heads fresh (Lab R2-1a): the newest accepted head and its bytes. */
export interface SessionHeadState {
  head?: SessionHead;
  signed?: Buffer;
}

/**
 * verifyToolCallChainWithHead plus head freshness against the stored state; same rules as Rust
 * verify_tool_call_log_ordered. DECODE with class prefix: "session:" (another agent/session than stored),
 * "rollback:" (lower count), "equivocation:" (different head, same count: keep both and alert), "closed:" (the stored
 * head is closed; only that same head is accepted after it). The stored head again is accepted. The state passed
 * in is never changed.
 */
export function verifyToolCallLogOrdered(
  signer: PublicKey, log: Uint8Array[], signedHead: Uint8Array, state: SessionHeadState, policy: Policy = DEFAULT_POLICY,
): { calls: ToolCall[]; head: SessionHead; state: SessionHeadState } {
  if ((state.head === undefined) !== (state.signed === undefined)) throw new UvPqError('DECODE', 'state: head and signed must be set together');
  const h = verifySessionHead(signer, signedHead, policy);
  const old = state.head;
  if (old && state.signed) {
    if (old.agent !== h.agent || old.session !== h.session) throw new UvPqError('DECODE', 'session: head is for another agent or session than the stored one');
    if (!state.signed.equals(Buffer.from(signedHead))) {
      if (old.closed) throw new UvPqError('DECODE', 'closed: the session was closed by the stored head');
      if (h.count < old.count) throw new UvPqError('DECODE', 'rollback: head older than the stored one');
      if (h.count === old.count) throw new UvPqError('DECODE', 'equivocation: a different head with the same count');
    }
  }
  const r = verifyToolCallChainWithHead(signer, log, signedHead, policy);
  return { calls: r.calls, head: r.head, state: { head: r.head, signed: Buffer.from(signedHead) } };
}

export function signMedia(signer: SecretKey, m: MediaManifest): Buffer {
  const stmt = encodeMedia(m);
  return pack(stmt, signInternal(signer, MEDIA_CONTEXT, stmt));
}

/** Verifies a media/site manifest against the content as received (hash and size). */
export function verifyMedia(signer: PublicKey, signed: Uint8Array, content: Uint8Array, policy: Policy = DEFAULT_POLICY): MediaManifest {
  const m = decodeMedia(unpack(signed, signer, MEDIA_CONTEXT, policy));
  if (m.size !== BigInt(content.length) || !m.contentHash.equals(sha512(content))) throw new UvPqError('AUTH', 'content differs from manifest');
  return m;
}

// ---- log checkpoints ---------------------------------------------------------------------------------------

/**
 * A signed statement "log `log` held `size` entries with head `head` at `timeMs`". `head` is whatever the log
 * itself chains (the last HMAC or hash of an HMAC/hash chain, a Merkle root), 16 to 64 bytes. Checkpoints form
 * their own chain (`seq`, `prev`), so a rewritten history needs a new signature from the checkpoint key, and any
 * checkpoint already copied elsewhere (a witness, a second store) then no longer matches.
 */
export interface LogCheckpoint {
  log: string;
  seq: bigint;
  size: bigint;
  head: Buffer;
  timeMs: bigint;
  /** SHA-512 of the previous signed checkpoint of this log, or GENESIS. */
  prev: Buffer;
}

function encodeCheckpoint(c: LogCheckpoint): Buffer {
  if (c.head.length < 16 || c.head.length > 64) throw new UvPqError('ENCODE', 'checkpoint head must be 16..64 bytes');
  return new Writer()
    .raw(MAGIC).u8(VERSION).u8(TYPE_CHECKPOINT)
    .short(field(c.log)).u64(c.seq).u64(c.size).short(c.head).u64(c.timeMs).raw(h64(c.prev, 'prev'))
    .done();
}

function decodeCheckpoint(b: Buffer): LogCheckpoint {
  const r = new Reader(b);
  head(r, TYPE_CHECKPOINT);
  const c: LogCheckpoint = { log: text(r.short()), seq: r.u64(), size: r.u64(), head: r.short(), timeMs: r.u64(), prev: r.raw(64) };
  r.end();
  if (c.head.length < 16 || c.head.length > 64) throw new UvPqError('DECODE', 'checkpoint head must be 16..64 bytes');
  return c;
}

export function signCheckpoint(signer: SecretKey, c: LogCheckpoint): Buffer {
  const stmt = encodeCheckpoint(c);
  return pack(stmt, signInternal(signer, CHECKPOINT_CONTEXT, stmt));
}

/** Verifies one checkpoint's signature and returns it. Recompute `head` from the log entries to tie it to the log. */
export function verifyCheckpoint(signer: PublicKey, signed: Uint8Array, policy: Policy = DEFAULT_POLICY): LogCheckpoint {
  return decodeCheckpoint(unpack(signed, signer, CHECKPOINT_CONTEXT, policy));
}

/**
 * Verifies a log's checkpoints in order: signatures, one log, seq 0,1,2,..., the prev chain, size and time never
 * decreasing, and the same size never with a different head (a fork). Throws DECODE / BAD_SIGNATURE / AUTH.
 */
export function verifyCheckpointChain(signer: PublicKey, checkpoints: Uint8Array[], policy: Policy = DEFAULT_POLICY): LogCheckpoint[] {
  const out: LogCheckpoint[] = [];
  let prev: Buffer = GENESIS;
  checkpoints.forEach((signed, i) => {
    const c = verifyCheckpoint(signer, signed, policy);
    if (c.seq !== BigInt(i) || !c.prev.equals(prev)) throw new UvPqError('DECODE', 'checkpoint chain broken (missing, inserted or reordered checkpoint)');
    const last = out[out.length - 1];
    if (last) {
      if (c.log !== last.log) throw new UvPqError('DECODE', 'checkpoint chain mixes logs');
      if (c.size < last.size) throw new UvPqError('AUTH', 'log shrank between checkpoints');
      if (c.timeMs < last.timeMs) throw new UvPqError('AUTH', 'checkpoint time went backwards');
      if (c.size === last.size && !c.head.equals(last.head)) throw new UvPqError('AUTH', 'same log size with a different head (fork)');
    }
    prev = link(signed);
    out.push(c);
  });
  return out;
}

/** Checks that two checkpoints of the same log, e.g. one from a witness, are consistent: same size implies same head. */
export function checkpointsConsistent(a: LogCheckpoint, b: LogCheckpoint): boolean {
  if (a.log !== b.log) return false;
  if (a.seq === b.seq) return a.size === b.size && a.head.equals(b.head) && a.timeMs === b.timeMs && a.prev.equals(b.prev);
  if (a.size === b.size) return a.head.equals(b.head);
  return (a.seq < b.seq) === (a.size < b.size);
}

// ---- wallet intents ----------------------------------------------------------------------------------------

export const WALLET_INTENT_CONTEXT = 'uv-wallet/intent';
/** Longest validity window of an intent (15 minutes, as the wallet core's prepared transactions). */
export const WALLET_INTENT_MAX_WINDOW_MS = 15n * 60_000n;
const AMOUNT_RE = /^(0|[1-9][0-9]{0,77})$/; // base units, decimal, fits uint256

export interface WalletIntent {
  /** UV account id. */
  account: string;
  /** Wallet identity id (server side). */
  wallet: string;
  /** CAIP-2 chain id, e.g. "eip155:56". */
  chain: string;
  /** Idempotency key of the operation. */
  operation: string;
  from: string;
  to: string;
  /** Asset id, e.g. "native" or "erc20:0x...". */
  asset: string;
  /** Amount in base units, decimal string. */
  amount: string;
  /** 16..64 random bytes, single use (the verifier records it). */
  nonce: Buffer;
  notBeforeMs: bigint;
  expiresMs: bigint;
  /** Policy reference under which the instruction was approved. */
  policy: string;
  /** SHA-512 of the exact prepared payload (e.g. the unsigned transaction or its canonical digest input). */
  payloadHash: Buffer;
}

function checkIntent(i: WalletIntent, err: 'ENCODE' | 'DECODE'): void {
  if (!AMOUNT_RE.test(i.amount)) throw new UvPqError(err, 'intent amount must be a decimal base-unit integer');
  if (i.nonce.length < 16 || i.nonce.length > 64) throw new UvPqError(err, 'intent nonce must be 16..64 bytes');
  if (i.expiresMs <= i.notBeforeMs || i.expiresMs - i.notBeforeMs > WALLET_INTENT_MAX_WINDOW_MS) {
    throw new UvPqError(err, 'intent validity window must be > 0 and at most 15 minutes');
  }
  if (i.payloadHash.length !== 64) throw new UvPqError(err, 'intent payloadHash must be 64 bytes');
}

function encodeIntent(i: WalletIntent): Buffer {
  checkIntent(i, 'ENCODE');
  return new Writer()
    .raw(MAGIC).u8(VERSION).u8(TYPE_WALLET_INTENT)
    .short(field(i.account)).short(field(i.wallet)).short(field(i.chain)).short(field(i.operation))
    .short(field(i.from)).short(field(i.to)).short(field(i.asset)).short(field(i.amount))
    .short(i.nonce).u64(i.notBeforeMs).u64(i.expiresMs).short(field(i.policy)).raw(i.payloadHash)
    .done();
}

function decodeIntent(b: Buffer): WalletIntent {
  const r = new Reader(b);
  head(r, TYPE_WALLET_INTENT);
  const i: WalletIntent = {
    account: text(r.short()), wallet: text(r.short()), chain: text(r.short()), operation: text(r.short()),
    from: text(r.short()), to: text(r.short()), asset: text(r.short()), amount: text(r.short()),
    nonce: r.short(), notBeforeMs: r.u64(), expiresMs: r.u64(), policy: text(r.short()), payloadHash: r.raw(64),
  };
  r.end();
  checkIntent(i, 'DECODE');
  return i;
}

/** Hash to put in `payloadHash`. */
export const intentPayloadHash = (payload: Uint8Array): Buffer => sha512(payload);

export function signWalletIntent(signer: SecretKey, i: WalletIntent): Buffer {
  const stmt = encodeIntent(i);
  return pack(stmt, signInternal(signer, WALLET_INTENT_CONTEXT, stmt));
}

export interface WalletIntentExpect {
  account: string;
  wallet: string;
  chain: string;
  /** The exact payload the server is about to act on; must hash to `payloadHash`. */
  payload: Uint8Array;
  nowMs: bigint;
  /** Return true if the nonce was already used (the verifier's store); a used nonce is refused as replay. */
  nonceSeen: (nonce: Buffer) => boolean;
}

/**
 * Verifies a signed intent for one action: signature (policy), account/wallet/chain, the exact payload, the
 * validity window and single use of the nonce. Throws BAD_SIGNATURE, POLICY, AUTH (mismatch, expired, not yet
 * valid, replay) or DECODE. Record the returned nonce as used in the same transaction that performs the action.
 */
export function verifyWalletIntent(signer: PublicKey, signed: Uint8Array, expect: WalletIntentExpect, policy: Policy = DEFAULT_POLICY): WalletIntent {
  const i = decodeIntent(unpack(signed, signer, WALLET_INTENT_CONTEXT, policy));
  if (i.account !== expect.account || i.wallet !== expect.wallet || i.chain !== expect.chain) {
    throw new UvPqError('AUTH', 'intent is for another account, wallet or chain');
  }
  if (!i.payloadHash.equals(sha512(expect.payload))) throw new UvPqError('AUTH', 'intent does not cover this payload');
  if (expect.nowMs < i.notBeforeMs) throw new UvPqError('AUTH', 'intent not yet valid');
  if (expect.nowMs >= i.expiresMs) throw new UvPqError('AUTH', 'intent expired');
  if (expect.nonceSeen(i.nonce)) throw new UvPqError('AUTH', 'intent nonce already used (replay)');
  return i;
}
