// Attack-lab F-01 reproduction ("invisible salamanders" against a non-key-committing AEAD).
// A MALICIOUS SENDER wraps a different data key for each of two recipients and builds one
// payload record whose AES-GCM tag is valid under both payload keys (one free 128-bit block,
// solved in GF(2^128)). Used by test/keycommit.test.ts and tools/gen-keycommit-vectors.ts.
// It re-implements the wire format on purpose (it plays the attacker); nothing here is library API.
import * as nc from 'node:crypto';
import { Writer, utf8 } from '../src/encoding.ts';
import { aesGcmSeal, hkdf, sha3_256 } from '../src/primitives.ts';
import { kemImpl } from '../src/kem.ts';
import type { PublicKey } from '../src/objects.ts';

// ---- GF(2^128) in GCM bit order (SP 800-38D §6.3) ----
const R = 0xe1n << 120n;
const MASK = (1n << 128n) - 1n;
const toBig = (b: Buffer): bigint => BigInt('0x' + b.toString('hex'));
const toBuf = (x: bigint): Buffer => Buffer.from(x.toString(16).padStart(32, '0'), 'hex');
function gmul(x: bigint, y: bigint): bigint {
  let z = 0n;
  let v = y;
  for (let i = 127n; i >= 0n; i--) {
    if ((x >> i) & 1n) z ^= v;
    v = v & 1n ? (v >> 1n) ^ R : v >> 1n;
  }
  return z & MASK;
}
function gpow(x: bigint, e: bigint): bigint {
  let r = 1n << 127n;
  let b = x;
  while (e > 0n) {
    if (e & 1n) r = gmul(r, b);
    b = gmul(b, b);
    e >>= 1n;
  }
  return r;
}
const ginv = (x: bigint): bigint => gpow(x, (1n << 128n) - 2n);
const ecb = (key: Buffer, block: Buffer): Buffer => {
  const c = nc.createCipheriv('aes-256-ecb', key, null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(block), c.final()]);
};
const ctrBlock = (nonce: Buffer, ctr: number) => {
  const b = Buffer.alloc(16);
  nonce.copy(b);
  b.writeUInt32BE(ctr, 12);
  return b;
};

/** n full ciphertext blocks || tag, valid under BOTH keys; block `free` absorbs the constraint. */
function collide(k1: Buffer, k2: Buffer, nonce: Buffer, want1: Map<number, Buffer>, want2: Map<number, Buffer>, n: number, free: number): Buffer {
  const H1 = toBig(ecb(k1, Buffer.alloc(16)));
  const H2 = toBig(ecb(k2, Buffer.alloc(16)));
  const ks = (k: Buffer, i: number) => ecb(k, ctrBlock(nonce, i + 2));
  const C: bigint[] = [];
  for (let i = 0; i < n; i++) {
    if (want1.has(i)) C.push(toBig(want1.get(i)!) ^ toBig(ks(k1, i)));
    else if (want2.has(i)) C.push(toBig(want2.get(i)!) ^ toBig(ks(k2, i)));
    else C.push(toBig(nc.randomBytes(16)));
  }
  const m = n + 1;
  const L = BigInt(n * 128);
  const coeff = (i: number) => gpow(H1, BigInt(m - i)) ^ gpow(H2, BigInt(m - i));
  const E1 = toBig(ecb(k1, ctrBlock(nonce, 1)));
  const E2 = toBig(ecb(k2, ctrBlock(nonce, 1)));
  let rhs = E1 ^ E2 ^ gmul(L, H1 ^ H2);
  for (let i = 0; i < n; i++) if (i !== free) rhs ^= gmul(C[i], coeff(i));
  C[free] = gmul(rhs, ginv(coeff(free)));
  let g = 0n;
  for (let i = 0; i < n; i++) g = gmul(g ^ C[i], H1);
  g = gmul(g ^ L, H1);
  return Buffer.concat([...C.map(toBuf), toBuf(E1 ^ g)]);
}

const blocks = (s: string) => {
  const b = Buffer.from(s.padEnd(Math.ceil(s.length / 16) * 16, ' '));
  return Array.from({ length: b.length / 16 }, (_, i) => b.subarray(i * 16, i * 16 + 16));
};

export interface Equivocation {
  envelope: Buffer;
  /** What each recipient would read if the envelope opened for them. */
  plaintextA: Buffer;
  plaintextB: Buffer;
}

/**
 * One envelope for recipients A and B, A's stanza wraps dekA, B's wraps dekB, one payload record
 * valid under both payload keys. For version 2 the sender must put ONE commitment in the core; it
 * commits to dekA, so B must refuse the envelope.
 */
export function equivocatingEnvelope(version: 1 | 2, context: string, a: PublicKey, b: PublicKey, msgA: string, msgB: string): Equivocation {
  const L = version === 1 ? 'v1' : 'v2';
  const dekA = nc.randomBytes(32);
  const dekB = nc.randomBytes(32);
  const pre = new Writer().raw(Buffer.from('UVPQ')).u8(version).u8(0x10).u16(0x0201).u8(0).u8(16).short(utf8(context)).raw(nc.randomBytes(32)).done();
  const core = version === 1 ? pre : Buffer.concat([pre, hkdf(dekA, sha3_256(pre), utf8('UVPQ-v2-COMMIT\0'), 32)]);
  const h = sha3_256(core);
  const stanza = (r: PublicKey, dek: Buffer) => {
    const { sharedSecret, ciphertext } = kemImpl(r.suite).encapsulate(r.key);
    const aad = new Writer().raw(h).u16(r.suite).raw(r.kid).done();
    const kek = hkdf(sharedSecret, h, Buffer.concat([utf8(`UVPQ-${L}-WRAP\0`), aad.subarray(32)]), 32);
    return new Writer().u16(r.suite).raw(r.kid).bytes(ciphertext).bytes(aesGcmSeal(kek, Buffer.alloc(12), aad, dek)).done();
  };
  const pk = (dek: Buffer) => hkdf(dek, h, utf8(`UVPQ-${L}-PAYLOAD\0`), 32);
  const bA = blocks(msgA);
  const bB = blocks(msgB);
  const wantA = new Map(bA.map((x, i) => [i, x] as [number, Buffer]));
  const wantB = new Map(bB.map((x, i) => [i + bA.length, x] as [number, Buffer]));
  const n = bA.length + bB.length + 1;
  const nonce = Buffer.alloc(12);
  nonce[11] = 1; // chunk 0, last
  const record = collide(pk(dekA), pk(dekB), nonce, wantA, wantB, n, n - 1);
  const envelope = new Writer().raw(core).u16(2).raw(stanza(a, dekA)).raw(stanza(b, dekB)).bytes(record).done();
  const dec = (k: Buffer) => {
    const d = nc.createDecipheriv('aes-256-gcm', k, nonce);
    d.setAuthTag(record.subarray(record.length - 16));
    return Buffer.concat([d.update(record.subarray(0, record.length - 16)), d.final()]);
  };
  return { envelope, plaintextA: dec(pk(dekA)), plaintextB: dec(pk(dekB)) };
}
