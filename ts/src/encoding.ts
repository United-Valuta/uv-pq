// UV-PQ v1 wire encoding: big-endian, length-prefixed, no optional fields.
// Every decoder is strict: trailing bytes, short reads and oversize
// lengths are errors (fail closed).

export class UvPqError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.code = code;
    this.name = 'UvPqError';
  }
}

/** Hard ceiling for any single length-prefixed field (64 MiB). */
export const MAX_FIELD = 64 * 1024 * 1024;

export class Writer {
  private parts: Buffer[] = [];
  u8(v: number): this {
    if (!Number.isInteger(v) || v < 0 || v > 0xff) throw new UvPqError('ENCODE', 'u8 range');
    this.parts.push(Buffer.from([v]));
    return this;
  }
  u16(v: number): this {
    if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new UvPqError('ENCODE', 'u16 range');
    const b = Buffer.alloc(2);
    b.writeUInt16BE(v);
    this.parts.push(b);
    return this;
  }
  u32(v: number): this {
    if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new UvPqError('ENCODE', 'u32 range');
    const b = Buffer.alloc(4);
    b.writeUInt32BE(v);
    this.parts.push(b);
    return this;
  }
  u64(v: bigint): this {
    if (v < 0n || v > 0xffffffffffffffffn) throw new UvPqError('ENCODE', 'u64 range');
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(v);
    this.parts.push(b);
    return this;
  }
  raw(b: Uint8Array): this {
    this.parts.push(Buffer.from(b));
    return this;
  }
  /** u32 length || bytes */
  bytes(b: Uint8Array): this {
    if (b.length > MAX_FIELD) throw new UvPqError('ENCODE', 'field too large');
    this.u32(b.length);
    return this.raw(b);
  }
  /** u8 length || bytes (labels, contexts: max 255) */
  short(b: Uint8Array): this {
    if (b.length > 255) throw new UvPqError('ENCODE', 'short field > 255');
    this.u8(b.length);
    return this.raw(b);
  }
  done(): Buffer {
    return Buffer.concat(this.parts);
  }
}

export class Reader {
  private off = 0;
  private readonly buf: Buffer;
  constructor(buf: Uint8Array) {
    this.buf = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  private need(n: number): void {
    if (n < 0 || this.off + n > this.buf.length) throw new UvPqError('DECODE', 'truncated');
  }
  u8(): number {
    this.need(1);
    return this.buf[this.off++];
  }
  u16(): number {
    this.need(2);
    const v = this.buf.readUInt16BE(this.off);
    this.off += 2;
    return v;
  }
  u32(): number {
    this.need(4);
    const v = this.buf.readUInt32BE(this.off);
    this.off += 4;
    return v;
  }
  u64(): bigint {
    this.need(8);
    const v = this.buf.readBigUInt64BE(this.off);
    this.off += 8;
    return v;
  }
  raw(n: number): Buffer {
    this.need(n);
    const v = Buffer.from(this.buf.subarray(this.off, this.off + n));
    this.off += n;
    return v;
  }
  bytes(max = MAX_FIELD): Buffer {
    const n = this.u32();
    if (n > max) throw new UvPqError('DECODE', 'field too large');
    return this.raw(n);
  }
  short(): Buffer {
    return this.raw(this.u8());
  }
  get offset(): number {
    return this.off;
  }
  remaining(): number {
    return this.buf.length - this.off;
  }
  rest(): Buffer {
    return this.raw(this.remaining());
  }
  end(): void {
    if (this.off !== this.buf.length) throw new UvPqError('DECODE', 'trailing bytes');
  }
}

export const utf8 = (s: string): Buffer => Buffer.from(s, 'utf8');

/** UTF-8 of a context/label string; refuses strings with lone surrogates (they would alias U+FFFD). */
export function contextBytes(s: string, max = 255): Buffer {
  if (typeof s !== 'string') throw new UvPqError('ENCODE', 'context must be a string');
  const b = Buffer.from(s, 'utf8');
  if (b.toString('utf8') !== s) throw new UvPqError('ENCODE', 'context is not well-formed Unicode');
  if (b.length > max) throw new UvPqError('ENCODE', `context > ${max} bytes`);
  return b;
}

const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
/** Decodes stored context/label bytes; invalid UTF-8 is a decode error, never replaced. */
export function decodeUtf8Strict(b: Uint8Array): string {
  try {
    return STRICT_UTF8.decode(b);
  } catch {
    throw new UvPqError('DECODE', 'invalid UTF-8');
  }
}

export function concat(...parts: Uint8Array[]): Buffer {
  return Buffer.concat(parts.map((p) => Buffer.from(p)));
}
