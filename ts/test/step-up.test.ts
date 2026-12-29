// Step-up approval pattern: an issuer signs a short-lived approval with hybrid ML-DSA-65 + Ed25519 (0x0101); a
// relying party verifies it against a pinned key and a pinned suite allow-list. The suite id travels inside the
// signature object AND is part of the signed message representative, so it cannot be swapped or stripped.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';

const CTX = 'example/step-up/v1';
const PINNED: uv.Policy = { kem: [], sig: [uv.SigSuite.MLDSA65_ED25519], aead: [] };
const approval = Buffer.from(JSON.stringify({ action: 'payout.approve', object: 'po_1', amount: '12.00', currency: 'EUR', dest: 'acct_x', nonce: 'n1', exp: 1_900_000_000 }));
const isCode = (c: string) => (e: unknown) => e instanceof uv.UvPqError && e.code === c;

test('step-up: sign with 0x0101, verify with a pinned key and pinned suite list', () => {
  const sk = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const sig = uv.sign(sk, CTX, approval);
  const p = uv.parseSignature(sig, PINNED);
  assert.equal(p.suite, uv.SigSuite.MLDSA65_ED25519); // the algorithm id a token can carry as "alg"
  assert.deepEqual(p.kid, sk.publicKey.kid); // key id for the relying party's key set
  assert.equal(p.context, CTX);
  assert.equal(uv.verify(sk.publicKey, CTX, approval, sig, PINNED), true);
  // public key survives encode/decode (what the relying party stores)
  const pk = uv.decodePublicKey(uv.encodePublicKey(sk.publicKey), uv.Kind.SigPublicKey, PINNED);
  assert.equal(uv.verify(pk, CTX, approval, sig, PINNED), true);
});

test('step-up: every wrong case is refused', () => {
  const sk = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const other = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const sig = uv.sign(sk, CTX, approval);
  const tampered = Buffer.from(approval);
  tampered[tampered.length - 2] ^= 1;
  assert.equal(uv.verify(sk.publicKey, CTX, tampered, sig, PINNED), false, 'changed payload');
  assert.equal(uv.verify(sk.publicKey, 'example/step-up/v2', approval, sig, PINNED), false, 'other purpose/version');
  assert.equal(uv.verify(other.publicKey, CTX, approval, sig, PINNED), false, 'other key');
  const flipped = Buffer.from(sig);
  flipped[flipped.length - 1] ^= 1;
  assert.equal(uv.verify(sk.publicKey, CTX, approval, flipped, PINNED), false, 'changed signature');
});

test('step-up: a suite outside the pinned list is refused fail-closed (no silent downgrade or upgrade)', () => {
  const sk87 = uv.generateSigKey(uv.SigSuite.MLDSA87_ED25519);
  const sig87 = uv.sign(sk87, CTX, approval);
  assert.throws(() => uv.verify(sk87.publicKey, CTX, approval, sig87, PINNED), isCode('POLICY'));
  // a migration widens the list in configuration; the token shape does not change
  const transition: uv.Policy = { kem: [], sig: [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.MLDSA87_ED25519], aead: [] };
  assert.equal(uv.verify(sk87.publicKey, CTX, approval, sig87, transition), true);
});

test('step-up: rewriting the suite id in the object header does not verify', () => {
  const sk = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const sig = Buffer.from(uv.sign(sk, CTX, approval));
  const p = uv.parseSignature(sig);
  // locate the big-endian suite id in the header and rewrite it to 0x0102
  const at = sig.indexOf(Buffer.from([0x01, 0x01]));
  assert.ok(at >= 0 && at < 16);
  sig[at + 1] = 0x02;
  const loose: uv.Policy = { kem: [], sig: [0x0101, 0x0102], aead: [] };
  let ok: boolean;
  try {
    ok = uv.verify(sk.publicKey, CTX, approval, sig, loose);
  } catch {
    ok = false;
  }
  assert.equal(ok, false);
  assert.equal(p.suite, 0x0101);
});
