// Indicative constant-time check (dudect-style Welch t-test). NOT a proof:
// JavaScript timing is noisy and the secret-dependent code lives in OpenSSL.
// It flags gross leaks in UV-PQ's own glue code. |t| > 10 => investigate.
//   1. X-Wing decapsulation: valid ciphertext vs. invalid (implicit rejection path).
//   2. Envelope stanza unwrap: tag wrong in first vs. last byte.
//   3. Hybrid verify: PQ part broken vs. Ed25519 part broken (both must cost the same: no short-circuit),
//      plus a swapped-order line and an A/A control for it.
import { performance } from 'node:perf_hooks';
import * as nc from 'node:crypto';
import * as uv from '../src/index.ts';
import { aesGcmOpen } from '../src/primitives.ts';

function welch(a: number[], b: number[]): number {
  const m = (x: number[]) => x.reduce((s, v) => s + v, 0) / x.length;
  const v = (x: number[], mu: number) => x.reduce((s, y) => s + (y - mu) ** 2, 0) / (x.length - 1);
  const ma = m(a), mb = m(b);
  return (ma - mb) / Math.sqrt(v(a, ma) / a.length + v(b, mb) / b.length);
}
function trim(x: number[]): number[] {
  const s = [...x].sort((p, q) => p - q);
  return s.slice(0, Math.floor(s.length * 0.9)); // drop the slowest 10% (GC, scheduling)
}
function measure(name: string, n: number, a: () => void, b: () => void): void {
  const ta: number[] = [], tb: number[] = [];
  for (let i = 0; i < n; i++) {
    const first = nc.randomInt(2) === 0; // interleave in random order
    for (const which of first ? [0, 1] : [1, 0]) {
      const t0 = performance.now();
      (which === 0 ? a : b)();
      (which === 0 ? ta : tb).push(performance.now() - t0);
    }
  }
  const t = welch(trim(ta), trim(tb));
  console.log(`${Math.abs(t) > 10 ? 'INVESTIGATE' : 'ok         '} t=${t.toFixed(2).padStart(7)}  ${name}`);
}

const n = parseInt(process.argv[2] ?? '1500', 10);
const kp = uv.xwingGenerate();
const { ciphertext } = uv.xwingEncapsulate(kp.publicKey);
const bad = Buffer.from(ciphertext);
bad[5] ^= 1;
measure('X-Wing decaps valid vs ML-KEM-invalid ciphertext', n, () => uv.xwingDecapsulate(ciphertext, kp.secretKey), () => uv.xwingDecapsulate(bad, kp.secretKey));

const key = nc.randomBytes(32), nonce = Buffer.alloc(12), aad = Buffer.alloc(36);
const ct = nc.createCipheriv('aes-256-gcm', key, nonce).setAAD(aad);
const sealed = Buffer.concat([ct.update(nc.randomBytes(32)), ct.final(), ct.getAuthTag()]);
const tagFirst = Buffer.from(sealed); tagFirst[32] ^= 1;
const tagLast = Buffer.from(sealed); tagLast[47] ^= 1;
// A fresh copy per call (inside the timed region, same cost for both classes): with one fixed Buffer per class the
// two classes sit at fixed, different addresses, and that alone gave |t| up to 160 with random sign per process
// (A/A control with identical contents showed the same spread; 2026-12-25, I_sidechannel.md).
const tryOpen = (c: Buffer) => () => { const b = Buffer.from(c); try { aesGcmOpen(key, nonce, aad, b); } catch { /* expected */ } };
measure('AES-GCM unwrap: tag error first byte vs last byte', n * 4, tryOpen(tagFirst), tryOpen(tagLast));
measure('AES-GCM unwrap (control A/A): same tag error twice', n * 4, tryOpen(tagFirst), tryOpen(Buffer.from(tagFirst)));

const sk = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const msg = Buffer.from('m');
const sig = uv.sign(sk, 'ct', msg);
const p = uv.parseSignature(sig);
const off = sig.length - p.signature.length;
const pqBroken = Buffer.from(sig); pqBroken[off + 10] ^= 1;
const edBroken = Buffer.from(sig); edBroken[sig.length - 10] ^= 1;
measure('hybrid verify: PQ part broken vs Ed25519 part broken', Math.floor(n / 3), () => uv.verify(sk.publicKey, 'ct', msg, pqBroken), () => uv.verify(sk.publicKey, 'ct', msg, edBroken));
// Controls for class 4 (J3 rerun 2026-12-29: one sign on two CPU families, but no control line yet). A data effect
// flips sign when the classes swap; a measurement-slot effect does not. The A/A line uses one signature twice.
measure('hybrid verify (swapped): Ed25519 part broken vs PQ part broken', Math.floor(n / 3), () => uv.verify(sk.publicKey, 'ct', msg, edBroken), () => uv.verify(sk.publicKey, 'ct', msg, pqBroken));
const pqBroken2 = Buffer.from(pqBroken); // a second fixed Buffer, same contents: same conditions as the A/B pair
measure('hybrid verify (control A/A): PQ part broken twice', Math.floor(n / 3), () => uv.verify(sk.publicKey, 'ct', msg, pqBroken), () => uv.verify(sk.publicKey, 'ct', msg, pqBroken2));
