// Writes vectors/uvpq-hwwrap-vectors.json (SPEC §8 method 3) with a software "hardware" double:
// wrapped = nonce (12) || AES-256-GCM(hw_key, nonce, aad, DEK). Throwaway test key and test secret only.
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as uv from '../src/index.ts';
import { aesGcmOpen, aesGcmSeal, randomBytes } from '../src/primitives.ts';

const hwKey = randomBytes(32);
const hw: uv.HardwareWrap = {
  platform: uv.HwPlatform.SoftwareTest,
  alias: 'uvpq.vector.v1',
  wrap: (dek, aad) => {
    const n = randomBytes(12);
    return Buffer.concat([n, aesGcmSeal(hwKey, n, aad, dek)]);
  },
  unwrap: (w, aad) => aesGcmOpen(hwKey, Buffer.from(w).subarray(0, 12), aad, Buffer.from(w).subarray(12)),
};
const sk = uv.generateKemKey();
const blob = uv.protectSecretKey(sk, { hardware: hw }, 'vector-device');
const out = {
  description: 'UV-PQ SPEC §8 method 3 vector. "Hardware" = software double: wrapped = nonce(12) || AES-256-GCM(hw_key, nonce, aad, DEK). Throwaway test key.',
  platform: uv.HwPlatform.SoftwareTest, alias: hw.alias, label: 'vector-device',
  hw_key: hwKey.toString('hex'), blob: blob.toString('hex'), secret_object: uv.encodeSecretKey(sk).toString('hex'),
};
fs.writeFileSync(path.join(import.meta.dirname, '..', '..', 'vectors', 'uvpq-hwwrap-vectors.json'), JSON.stringify(out, null, 1) + '\n');
console.log('wrote uvpq-hwwrap-vectors.json');
