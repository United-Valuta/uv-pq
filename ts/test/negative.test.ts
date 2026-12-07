// Wycheproof-style negative tests: malformed or malicious key material and
// signatures that a correct implementation must reject.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uv from '../src/index.ts';
import { keyId } from '../src/objects.ts';

const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code ?? (e as Error).name;
  }
  return 'NO_ERROR';
};

function kemPub(key: Buffer): uv.PublicKey {
  return { kind: uv.Kind.KemPublicKey, suite: uv.KemSuite.XWING, key, kid: keyId(uv.Kind.KemPublicKey, uv.KemSuite.XWING, key) };
}

test('X25519 low-order recipient point is refused (RFC 7748 §6.1)', () => {
  const good = uv.generateKemKey().publicKey.key;
  for (const low of ['00'.repeat(32), '01' + '00'.repeat(31), 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800']) {
    const k = Buffer.concat([good.subarray(0, 1184), Buffer.from(low, 'hex')]);
    assert.equal(code(() => uv.seal(Buffer.from('x'), { context: 'c', recipients: [kemPub(k)] })), 'KEM', low.slice(0, 8));
  }
});

test('ML-KEM-768 encapsulation key with a coefficient >= q is refused (FIPS 203 §7.2 modulus check)', () => {
  const good = Buffer.from(uv.generateKemKey().publicKey.key);
  // First 12-bit coefficient = 0xFFF (4095 >= q = 3329).
  good[0] = 0xff;
  good[1] |= 0x0f;
  assert.equal(code(() => uv.seal(Buffer.from('x'), { context: 'c', recipients: [kemPub(good)] })), 'KEY');
});

test('wrong-length keys and ciphertexts are refused', () => {
  const kp = uv.xwingGenerate();
  assert.equal(code(() => uv.xwingEncapsulate(kp.publicKey.subarray(1))), 'KEY');
  assert.equal(code(() => uv.xwingDecapsulate(Buffer.alloc(1119), kp.secretKey)), 'KEM');
  assert.equal(code(() => uv.xwingKeyPairDerand(Buffer.alloc(31))), 'KEY');
});

test('Ed25519 component with non-canonical S (S + L) is rejected', () => {
  const k = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const msg = Buffer.from('m');
  const sig = uv.sign(k, 'c', msg);
  // L = 2^252 + 27742317777372353535851937790883648493 (little-endian add to S)
  const L = Buffer.from('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010', 'hex');
  const t = Buffer.from(sig);
  const s = t.length - 32;
  let carry = 0;
  for (let i = 0; i < 32; i++) {
    const v = t[s + i] + L[i] + carry;
    t[s + i] = v & 0xff;
    carry = v >> 8;
  }
  assert.equal(uv.verify(k.publicKey, 'c', msg, t), false);
});

test('signature of one suite presented as another suite is refused', () => {
  const k = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const sig = Buffer.from(uv.sign(k, 'c', Buffer.from('m')));
  sig.writeUInt16BE(uv.SigSuite.MLDSA87_ED25519, 6);
  assert.equal(code(() => uv.verify(k.publicKey, 'c', Buffer.from('m'), sig)), 'DECODE');
});

test('all-zero and all-0xff ML-DSA public keys never verify', () => {
  const k = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const sig = uv.sign(k, 'c', Buffer.from('m'));
  for (const fill of [0, 0xff]) {
    const key = Buffer.concat([Buffer.alloc(1952, fill), k.publicKey.key.subarray(1952)]);
    const pub = { ...k.publicKey, key };
    assert.equal(uv.verify(pub, 'c', Buffer.from('m'), sig), false);
  }
});
