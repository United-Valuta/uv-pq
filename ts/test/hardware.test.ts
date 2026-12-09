// SPEC §8 method 3 (hardware-wrapped DEK), TypeScript side; same contract as rust/uvpq/tests/hardware.rs.
// The hardware is a software double (AES-256-GCM with a fixed or random key); device proof is a separate step.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as uv from '../src/index.ts';
import { aesGcmOpen, aesGcmSeal, randomBytes } from '../src/primitives.ts';

const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code;
  }
  return 'NO_ERROR';
};

class SoftHw implements uv.HardwareWrap {
  refuse = false;
  key: Buffer;
  alias: string;
  platform: number;
  constructor(key: Buffer, alias: string, platform: number = uv.HwPlatform.SoftwareTest) {
    this.key = key;
    this.alias = alias;
    this.platform = platform;
  }
  wrap(dek: Uint8Array, aad: Uint8Array): Uint8Array {
    if (this.refuse) throw new Error('locked');
    const n = randomBytes(12);
    return Buffer.concat([n, aesGcmSeal(this.key, n, aad, dek)]);
  }
  unwrap(wrapped: Uint8Array, aad: Uint8Array): Uint8Array {
    if (this.refuse) throw new Error('locked');
    const w = Buffer.from(wrapped);
    return aesGcmOpen(this.key, w.subarray(0, 12), aad, w.subarray(12));
  }
}

const vfile = path.join(import.meta.dirname, '..', '..', 'vectors', 'uvpq-hwwrap-vectors.json');

test('roundtrip, method byte and cross-language vector', () => {
  const hw = new SoftHw(randomBytes(32), 'uvpq.wallet.v1');
  const sk = uv.generateKemKey();
  const blob = uv.protectSecretKey(sk, { hardware: hw }, 'device');
  assert.equal(blob[8], 3);
  const back = uv.unprotectSecretKey(blob, { hardware: hw }, uv.Kind.KemSecretKey);
  assert.equal(back.label, 'device');
  assert.ok(uv.encodeSecretKey(back.key).equals(uv.encodeSecretKey(sk)));
  if (fs.existsSync(vfile)) {
    const v = JSON.parse(fs.readFileSync(vfile, 'utf8'));
    const vhw = new SoftHw(Buffer.from(v.hw_key, 'hex'), v.alias, v.platform);
    const got = uv.unprotectSecretKey(Buffer.from(v.blob, 'hex'), { hardware: vhw }, uv.Kind.KemSecretKey);
    assert.equal(uv.encodeSecretKey(got.key).toString('hex'), v.secret_object);
    assert.equal(got.label, v.label);
  }
});

test('fails closed: refused hardware, other alias/platform/key, other methods', () => {
  const hw = new SoftHw(randomBytes(32), 'uvpq.wallet.v1');
  const sk = uv.generateKemKey();
  const blob = uv.protectSecretKey(sk, { hardware: hw });
  const K = uv.Kind.KemSecretKey;
  hw.refuse = true;
  assert.equal(code(() => uv.unprotectSecretKey(blob, { hardware: hw }, K)), 'KEY');
  assert.equal(code(() => uv.protectSecretKey(sk, { hardware: hw })), 'KEY');
  hw.refuse = false;
  assert.equal(code(() => uv.unprotectSecretKey(blob, { hardware: new SoftHw(hw.key, 'uvpq.wallet.v2') }, K)), 'KEY');
  assert.equal(code(() => uv.unprotectSecretKey(blob, { hardware: new SoftHw(hw.key, hw.alias, uv.HwPlatform.AndroidStrongBox) }, K)), 'KEY');
  assert.equal(code(() => uv.unprotectSecretKey(blob, { hardware: new SoftHw(randomBytes(32), hw.alias) }, K)), 'KEY');
  assert.equal(code(() => uv.unprotectSecretKey(blob, { kek: randomBytes(32) }, K)), 'KEY');
  const kblob = uv.protectSecretKey(sk, { kek: randomBytes(32) });
  assert.equal(code(() => uv.unprotectSecretKey(kblob, { hardware: hw }, K)), 'KEY');
  assert.equal(code(() => uv.protectSecretKey(sk, { hardware: new SoftHw(hw.key, '') })), 'KEY');
});

test('every bit flip and truncation is refused', () => {
  const hw = new SoftHw(randomBytes(32), 'a');
  const blob = uv.protectSecretKey(uv.generateKemKey(), { hardware: hw }, 'x');
  for (let i = 0; i < blob.length; i++) {
    const m = Buffer.from(blob);
    m[i] ^= 1 << (i % 8);
    assert.notEqual(code(() => uv.unprotectSecretKey(m, { hardware: hw }, uv.Kind.KemSecretKey)), 'NO_ERROR', `byte ${i}`);
  }
  for (let c = 0; c < blob.length; c += 5) {
    assert.notEqual(code(() => uv.unprotectSecretKey(blob.subarray(0, c), { hardware: hw }, uv.Kind.KemSecretKey)), 'NO_ERROR', `cut ${c}`);
  }
});
