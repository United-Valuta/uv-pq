// KEM suite 0x0004 (FrodoKEM-1344 + ML-KEM-1024 + P-384) is implemented in the Rust crate only. The TypeScript
// reference names it and refuses it with SUITE; it also re-derives the FrodoKEM KAT randomness that the Rust test uses.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { KemSuite, UvPqError, generateKemKey } from '../src/index.ts';
import { NistKatDrbg } from '../tools/gen-frodo-kat-vector.ts';

test('suite 0x0004 is refused with SUITE in TypeScript, never mistaken for another suite', () => {
  assert.equal(KemSuite.FRODO1344_MLKEM1024_P384, 0x0004);
  assert.throws(() => generateKemKey(KemSuite.FRODO1344_MLKEM1024_P384), (e: unknown) => e instanceof UvPqError && e.code === 'SUITE');
});

test('FrodoKEM KAT vector: the stored randomness is the NIST CTR_DRBG output for the KAT seed', () => {
  const v = JSON.parse(fs.readFileSync(new URL('../../vectors/frodokem1344shake-kat0.json', import.meta.url), 'utf8'));
  const d = new NistKatDrbg(Buffer.from(v.seed, 'hex'));
  assert.equal(d.randombytes(112).toString('hex'), v.keygen_randomness);
  assert.equal(d.randombytes(96).toString('hex'), v.encaps_randomness);
  assert.deepEqual([v.pk_len, v.sk_len, v.ct_len], [21520, 43088, 21696]);
  assert.match(v.source, /^https:\/\/github\.com\/microsoft\/PQCrypto-LWEKE\//);
});
