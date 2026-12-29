// Side-channel and fault regression tests from the 2026-12-23 research round (side-channel and fault attacks, 2025-2026).
// Each test names the proposal it implements. They test what the library does at its API boundary; they cannot
// inject a real hardware fault, so a corrupted secret key stands in for a faulted computation (same detection path).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as nc from 'node:crypto';
import * as uv from '../src/index.ts';
import { SIG_PARAMS } from '../src/suites.ts';
import { pqVerifyTwice, sigSign, sigVerify } from '../src/sig.ts';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { mlkem1024Decapsulate, mlkem1024Encapsulate, mlkem1024Generate } from '../src/kem.ts';

const err = (fn: () => unknown): uv.UvPqError | undefined => {
  try { fn(); } catch (e) { if (e instanceof uv.UvPqError) return e; throw e; }
  return undefined;
};
const ctx = Buffer.from('uvpq-test/sidechannel');
const msg = Buffer.from('same message every time');
const pqBytes = (suite: number) => SIG_PARAMS.get(suite)!.pqSignatureBytes;

// T-HEDGE-1 (2026/1344, 2026/2567, arXiv 2612.08803): signing must be hedged, i.e. fresh randomness per signature.
// A silent fall-back to deterministic signing (OpenSSL "deterministic" = 1, a backend change, stuck randomness)
// would make repeated signatures of the same message identical. Built-in negative control: the Ed25519 half of a
// hybrid signature IS deterministic (RFC 8032), so the same check must report it as repeated.
test('T-HEDGE-1 repeated signatures of one message differ in the PQ part (ML-DSA and SLH-DSA)', () => {
  const runs: [number, number][] = [
    [uv.SigSuite.MLDSA65_ED25519, 16], [uv.SigSuite.MLDSA87_ED25519, 16], [uv.SigSuite.MLDSA87, 16],
    [uv.SigSuite.SLHDSA128S_ED25519, 3],
  ];
  for (const [suite, n] of runs) {
    const k = uv.generateSigKey(suite);
    const sigs = Array.from({ length: n }, () => sigSign({ suite, secretKey: k.key }, ctx, msg));
    const pq = new Set(sigs.map((s) => s.subarray(0, pqBytes(suite)).toString('hex')));
    assert.equal(pq.size, n, `suite 0x${suite.toString(16)}: ${n - pq.size} repeated PQ signatures`);
    if (SIG_PARAMS.get(suite)!.ed25519) {
      const ed = new Set(sigs.map((s) => s.subarray(pqBytes(suite)).toString('hex')));
      assert.equal(ed.size, 1, 'control: the deterministic Ed25519 half must be seen as repeated');
    }
  }
});

// T-VAS-SLH (SLasH-DSA, arXiv 2509.13048: software-only Rowhammer forged SLH-DSA-SHA2-128s in OpenSSL 3.5.1 from
// faulty signatures). Countermeasure: verify-after-sign (objects.ts) releases no signature that fails against the
// stored public key. A bit flip in SK.seed, PK.seed or PK.root yields such a signature and must be refused.
// A flip in SK.prf only changes the per-signature randomiser R: the signature stays valid and is released, which is
// harmless (SK.prf is not needed to forge, FIPS 205 section 9.2). This is asserted so that the behaviour is known.
test('T-VAS-SLH verify-after-sign refuses faulty SLH-DSA and pure ML-DSA signatures', () => {
  const cases: [number, string[]][] = [
    [uv.SigSuite.SLHDSA128S_ED25519, ['SK.seed', 'PK.seed', 'PK.root']],
    [uv.SigSuite.SLHDSA256S_ED25519, ['SK.seed']], // 256s signing is slow: one flip
  ];
  for (const [suite, parts] of cases) {
    const n = SIG_PARAMS.get(suite)!.pqSecretBytes / 4, at = { 'SK.seed': 0, 'SK.prf': n, 'PK.seed': 2 * n, 'PK.root': 3 * n } as Record<string, number>;
    const sk = uv.generateSigKey(suite);
    for (const part of parts) {
      const bad = { ...sk, key: Buffer.from(sk.key) };
      bad.key[at[part]! + n - 1] ^= 0x01;
      assert.equal(err(() => uv.sign(bad, 'tvas', msg))?.code, 'BACKEND', `0x${suite.toString(16)} ${part}`);
    }
    if (suite === uv.SigSuite.SLHDSA128S_ED25519) {
      const prf = { ...sk, key: Buffer.from(sk.key) };
      prf.key[at['SK.prf']!] ^= 0x01;
      assert.ok(uv.verify(sk.publicKey, 'tvas', msg, uv.sign(prf, 'tvas', msg)), 'SK.prf flip: still a valid signature');
    }
  }
  const md = uv.generateSigKey(uv.SigSuite.MLDSA87);
  const bad = { ...md, key: Buffer.from(md.key) };
  bad.key[0] ^= 0x01; // pure ML-DSA-87 (0x0105): R-01 covered only the hybrid suites
  assert.equal(err(() => uv.sign(bad, 'tvas', msg))?.code, 'BACKEND');
});

// T-VAS-2 (KPLG24, arXiv 2612.08803): a refused signature must not leak the candidate. The error is the same fixed
// text for every suite and every fault position, carries no bytes, no length and no extra fields.
test('T-VAS-2 a refusal carries no candidate bytes, no length and the same text for every suite', () => {
  const seen = new Set<string>();
  for (const suite of [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.MLDSA87_ED25519, uv.SigSuite.MLDSA87, uv.SigSuite.SLHDSA128S_ED25519]) {
    const sk = uv.generateSigKey(suite);
    for (const i of [0, sk.key.length - 1]) {
      const bad = { ...sk, key: Buffer.from(sk.key) };
      bad.key[i] ^= 0x80;
      const e = err(() => uv.sign(bad, 'tvas2', msg));
      if (!e) continue; // 0x0105 has no Ed25519 seed: its last byte is still ML-DSA seed, refused above
      assert.equal(e.code, 'BACKEND');
      assert.deepEqual(Object.keys(e).sort(), ['code', 'name'], 'no extra fields on the error');
      assert.doesNotMatch(e.message, /[0-9a-f]{16}|\d{3,}/, 'no hex and no byte counts in the message');
      seen.add(e.message);
    }
  }
  assert.equal(seen.size, 1);
});

// T-FO-FULLCMP (2026/1682 and partial-comparison bugs): ML-KEM implicit rejection must cover the WHOLE ciphertext.
// One bit flipped at every byte position of a valid ML-KEM-1024 ciphertext (0x0003) must give the rejection value
// J(z, c') = SHAKE256(z || c', 32) of FIPS 203 Algorithm 18, computed here independently from the backend.
test('T-FO-FULLCMP ML-KEM-1024: a flip at every ciphertext byte gives exactly the implicit-rejection key', () => {
  const kp = mlkem1024Generate();
  const { ciphertext, sharedSecret } = mlkem1024Encapsulate(kp.publicKey);
  assert.ok(mlkem1024Decapsulate(ciphertext, kp.secretKey).equals(sharedSecret));
  const z = nc.createHash('shake256', { outputLength: 64 }).update(kp.secretKey).digest().subarray(32, 64); // d || z
  let checked = 0;
  for (let i = 0; i < ciphertext.length; i++) {
    const bit = [0, 3, 7][i % 3]!; // vary the bit inside the byte
    const c2 = Buffer.from(ciphertext); c2[i] ^= 1 << bit;
    const k = mlkem1024Decapsulate(c2, kp.secretKey);
    const j = nc.createHash('shake256', { outputLength: 32 }).update(Buffer.concat([z, c2])).digest();
    assert.ok(k.equals(j), `byte ${i}: not the implicit-rejection value`);
    assert.ok(!k.equals(sharedSecret));
    checked++;
  }
  assert.equal(checked, 1568);
});

// T-VERIFY-2 (ePrint 2025/2029: a single fault in ML-DSA verification can make a forgery pass). The PQ check runs twice
// and both runs must accept. Simulated fault: the PQ primitive wrongly accepts once; the second, real run refuses.
test('T-VERIFY-2 one faulty PQ verification does not let a forged signature pass', () => {
  for (const suite of [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.MLDSA87]) {
    const k = uv.generateSigKey(suite), good = sigSign({ suite, secretKey: k.key }, ctx, msg);
    const forged = Buffer.from(good); forged[10] ^= 1; // PQ part changed, Ed25519 part (if any) still valid
    assert.equal(sigVerify(suite, k.publicKey.key, ctx, msg, forged), false);
    assert.equal(sigVerify(suite, k.publicKey.key, ctx, msg, good), true);
  }
  let calls = 0;
  const faultOnce = () => ++calls === 1; // wrong accept once, then the real refusal
  assert.equal(pqVerifyTwice(faultOnce, Buffer.alloc(0), {} as nc.KeyObject, Buffer.alloc(0), new Uint8Array()), false);
  assert.equal(calls, 2);
  calls = 0;
  assert.equal(pqVerifyTwice(() => { calls++; return true; }, Buffer.alloc(0), {} as nc.KeyObject, Buffer.alloc(0), new Uint8Array()), true);
  assert.equal(calls, 2, 'both runs happen for a valid signature');
  calls = 0;
  assert.equal(pqVerifyTwice(() => { calls++; return false; }, Buffer.alloc(0), {} as nc.KeyObject, Buffer.alloc(0), new Uint8Array()), false);
  assert.equal(calls, 2, 'both runs happen for an invalid signature too (no short-circuit: same cost whichever half is broken)');
  assert.equal(pqVerifyTwice(() => 1 as unknown as boolean, Buffer.alloc(0), {} as nc.KeyObject, Buffer.alloc(0), new Uint8Array()), false, 'only exactly true accepts');
});

// Round 25, C-c: no test switch that replaces a verifier may exist in shipped code (src and, if built, dist).
// The pattern is deliberately broad (any `ForTest`): a false hit fails closed and is fixed by renaming, never by
// narrowing the pattern.
test('T-NOHOOK no shipped file contains a verifier override or a *ForTest export', () => {
  const root = path.join(import.meta.dirname, '..');
  const files = ['src', 'dist'].flatMap((d) => { const p = path.join(root, d); return fs.existsSync(p) ? fs.readdirSync(p, { recursive: true }).map((f) => path.join(p, String(f))).filter((f) => /\.(ts|js|mjs|cjs)$/.test(f)) : []; });
  assert.ok(files.length > 10);
  for (const f of files) assert.doesNotMatch(fs.readFileSync(f, 'utf8'), /ForTest|pqVerifyImpl|setPqVerify/, f);
});
