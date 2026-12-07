// Mutation fuzzer for every UV-PQ v1 decoder.
// Invariants:
//   1. Decoders only ever throw UvPqError (no TypeError/RangeError/OpenSSL error leaks).
//   2. open() of a mutated envelope either fails or returns EXACTLY the original plaintext
//      (a mutation in another recipient's stanza is allowed to be harmless).
//   3. verify() of a mutated signature/message never returns true.
// Usage: node test/fuzz.ts [iterations]   (also run briefly by fuzz.test.ts)
import * as nc from 'node:crypto';
import * as uv from '../src/index.ts';

/** Always returns a buffer that differs from the input. */
function mutate(b: Buffer): Buffer {
  for (;;) {
    const m = mutateOnce(b);
    if (!m.equals(b)) return m;
  }
}

function mutateOnce(b: Buffer): Buffer {
  const x = Buffer.from(b);
  switch (nc.randomInt(6)) {
    case 0: { // bit flip
      const i = nc.randomInt(x.length);
      x[i] ^= 1 << nc.randomInt(8);
      return x;
    }
    case 1: // truncate
      return x.subarray(0, nc.randomInt(x.length));
    case 2: { // insert random bytes
      const i = nc.randomInt(x.length + 1);
      return Buffer.concat([x.subarray(0, i), nc.randomBytes(1 + nc.randomInt(8)), x.subarray(i)]);
    }
    case 3: { // flip within the first 64 bytes (header/core)
      const i = nc.randomInt(Math.min(64, x.length));
      x[i] = nc.randomInt(256);
      return x;
    }
    case 4: { // overwrite a 4-byte length-ish window with a large value
      const i = nc.randomInt(Math.max(1, x.length - 4));
      x.writeUInt32BE(nc.randomInt(0xffffffff), i);
      return x;
    }
    default: // append
      return Buffer.concat([x, nc.randomBytes(1 + nc.randomInt(32))]);
  }
}

export function fuzz(iterations: number): { runs: number; failures: string[] } {
  const failures: string[] = [];
  const kem = uv.generateKemKey();
  const other = uv.generateKemKey(uv.KemSuite.MLKEM1024_P384); // both KEM suites in one envelope
  const sk = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const authority = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const pt = nc.randomBytes(70000);
  const env = uv.seal(pt, { context: 'fuzz/env', recipients: [other.publicKey, kem.publicKey], signer: sk }); // v2 (key-committing)
  const env1 = uv.seal(pt, { context: 'fuzz/env', recipients: [other.publicKey, kem.publicKey], signer: sk, version: 1 }); // legacy v1
  const msg = Buffer.from('fuzz message');
  const sig = uv.sign(sk, 'fuzz/sig', msg);
  const pubObj = uv.encodePublicKey(kem.publicKey);
  const pubObj2 = uv.encodePublicKey(other.publicKey);
  const rot = uv.issueRotation({ authority, oldKey: kem.publicKey, newKey: other.publicKey, issuedAtMs: 1n, oldKeyNotAfterMs: 2n, reason: 1 });
  const prot = uv.protectSecretKey(kem, { kek: Buffer.alloc(32, 1) }, 'fuzz');

  const guard = (what: string, fn: () => void) => {
    try {
      fn();
    } catch (e) {
      if (!(e instanceof uv.UvPqError)) failures.push(`${what}: non-UvPqError ${(e as Error).name}: ${(e as Error).message}`);
    }
  };

  for (let i = 0; i < iterations; i++) {
    const m = mutate(i % 4 < 2 ? env : env1);
    guard('open', () => {
      const o = uv.open(m, { context: 'fuzz/env', keys: [i % 2 ? other : kem], signers: [sk.publicKey], requireSignature: true });
      if (!o.plaintext.equals(pt)) failures.push('open: returned altered plaintext');
    });
    const ms = mutate(sig);
    guard('verify', () => {
      if (uv.verify(sk.publicKey, 'fuzz/sig', msg, ms)) failures.push('verify: mutated signature accepted');
    });
    guard('verify-msg', () => {
      if (uv.verify(sk.publicKey, 'fuzz/sig', mutate(msg), sig)) failures.push('verify: mutated message accepted');
    });
    guard('decodePublicKey', () => { uv.decodePublicKey(mutate(i % 2 ? pubObj2 : pubObj), uv.Kind.KemPublicKey); });
    guard('verifyRotation', () => {
      const r = uv.verifyRotation(mutate(rot), authority.publicKey);
      if (!r.newKey.kid.equals(other.publicKey.kid) || !r.oldKey.kid.equals(kem.publicKey.kid)) failures.push('rotation: altered statement accepted');
    });
    guard('unprotect', () => {
      const r = uv.unprotectSecretKey(mutate(prot), { kek: Buffer.alloc(32, 1) }, uv.Kind.KemSecretKey);
      if (!r.key.key.equals(kem.key)) failures.push('unprotect: altered key returned');
    });
    guard('rewrap', () => { uv.rewrap(mutate(i % 3 ? env : env1), { using: [kem], add: [other.publicKey] }); });
  }
  return { runs: iterations, failures };
}

if (import.meta.main) {
  const n = parseInt(process.argv[2] ?? '2000', 10);
  const t = Date.now();
  const r = fuzz(n);
  console.log(`fuzz: ${r.runs} iterations × 7 targets in ${Date.now() - t} ms, ${r.failures.length} failures`);
  for (const f of [...new Set(r.failures)].slice(0, 20)) console.log('  ', f);
  process.exit(r.failures.length ? 1 : 0);
}
