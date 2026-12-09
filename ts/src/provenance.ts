// Signed provenance statements (SPEC §7.4), TypeScript reference; byte-identical to rust/uvpq/src/provenance.rs.
// * AI-agent tool calls: hybrid-signed, hash-chained per session ("uvpq-provenance/tool-call").
// * Media / site manifests: content hash, size, publisher, assertions ("uvpq-provenance/media").
// A statement proves who signed which bytes; it does not prove the content is true or that an agent was not misled.
import { Reader, UvPqError, Writer, contextBytes, decodeUtf8Strict } from './encoding.ts';
import { signInternal, verifyInternal } from './objects.ts';
import type { PublicKey, SecretKey } from './objects.ts';
import { sha512 } from './primitives.ts';
import { DEFAULT_POLICY } from './suites.ts';
import type { Policy } from './suites.ts';

export const TOOL_CALL_CONTEXT = 'uvpq-provenance/tool-call';
export const MEDIA_CONTEXT = 'uvpq-provenance/media';
const MAGIC = Buffer.from('UVPQPROV', 'latin1');
const VERSION = 1;
const TYPE_TOOL_CALL = 1;
const TYPE_MEDIA = 2;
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
