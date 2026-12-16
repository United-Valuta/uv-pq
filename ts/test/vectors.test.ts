// UV-PQ v1 frozen interoperability vectors. Any implementation (Rust, Dart,
// Kotlin, this one after a refactor) must reproduce keys and open/verify
// every object exactly as stated. A failure here means the wire format moved.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { shake256 } from '../src/primitives.ts';

const v = JSON.parse(readFileSync(new URL('../../vectors/uvpq-v1-vectors.json', import.meta.url), 'utf8'));
const h = (s: string) => Buffer.from(s, 'hex');
const seed = (label: string, n: number) => shake256(Buffer.from(`UVPQ-v1-test-vector\0${label}`), n);

const kem = (name: string) => uv.decodeSecretKey(h(v.keys[name].secret_object), uv.Kind.KemSecretKey);
const sigPub = (name: string) => uv.decodePublicKey(h(v.keys[name].public_object), uv.Kind.SigPublicKey);

test('v1 vectors: keys rebuild from seeds; key ids and encodings are stable', () => {
  const a = kem('alice_kem');
  assert.equal(a.key.toString('hex'), seed('alice-kem', 32).toString('hex'));
  assert.equal(uv.encodePublicKey(a.publicKey).toString('hex'), v.keys.alice_kem.public_object);
  const c = kem('carol_kem'); // suite 0x0002 MLKEM1024-P384
  assert.equal(c.suite, uv.KemSuite.MLKEM1024_P384);
  assert.equal(c.key.toString('hex'), seed('carol-kem', 32).toString('hex'));
  assert.equal(c.publicKey.key.length, 1665);
  for (const name of Object.keys(v.keys)) {
    const kind = name.endsWith('_kem') ? uv.Kind.KemSecretKey : uv.Kind.SigSecretKey;
    const sk = uv.decodeSecretKey(h(v.keys[name].secret_object), kind);
    assert.equal(sk.publicKey.kid.toString('hex'), v.keys[name].kid, name);
    assert.equal(uv.encodePublicKey(sk.publicKey).toString('hex'), v.keys[name].public_object, name);
  }
  const s = uv.decodeSecretKey(h(v.keys.signer_mldsa65_ed25519.secret_object), uv.Kind.SigSecretKey);
  assert.equal(s.key.toString('hex'), Buffer.concat([seed('signer/pq', 32), seed('signer/ed', 32)]).toString('hex'));
});

test('v1 vectors: signatures', () => {
  for (const s of v.signatures) {
    const ok = uv.verify(sigPub(s.signer), s.verify_context ?? s.context, h(s.message), h(s.object));
    assert.equal(ok, s.expect, `${s.signer} ${s.verify_context ?? s.context}`);
  }
});

test('v1 vectors: envelopes open to the stated plaintext', () => {
  for (const e of v.envelopes) {
    const o = uv.open(h(e.object), {
      context: e.context,
      keys: [kem(e.open_with)],
      signers: e.signer ? [sigPub(e.signer)] : [],
      requireSignature: Boolean(e.signer),
      allowV1: true,
    });
    assert.equal(o.plaintext.toString('hex'), e.plaintext, e.name);
  }
});
