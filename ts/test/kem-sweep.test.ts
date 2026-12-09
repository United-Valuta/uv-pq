// Ciphertext byte sweep (research round 2026-12-09, improvement 2; lesson of wolfSSL CVE-2026-10097, where a
// decapsulation ignored part of the ciphertext): flip one bit in EVERY ciphertext byte, including the last 32,
// for every KEM suite. The ML-KEM part must never throw (implicit rejection, FIPS 203) and must change the shared
// secret deterministically; the classical part must change the secret or be refused explicitly (public data).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  mlkem1024Decapsulate, mlkem1024Encapsulate, mlkem1024Generate, mlkem1024p384Decapsulate, mlkem1024p384Encapsulate,
  mlkem1024p384Generate, xwingDecapsulate, xwingEncapsulate, xwingGenerate,
} from '../src/kem.ts';

const SUITES = [
  { name: 'X-Wing 0x0001', mlkemBytes: 1088, gen: xwingGenerate, enc: xwingEncapsulate, dec: xwingDecapsulate },
  { name: 'ML-KEM-1024+P-384 0x0002', mlkemBytes: 1568, gen: mlkem1024p384Generate, enc: mlkem1024p384Encapsulate, dec: mlkem1024p384Decapsulate },
  { name: 'ML-KEM-1024 0x0003', mlkemBytes: 1568, gen: mlkem1024Generate, enc: mlkem1024Encapsulate, dec: mlkem1024Decapsulate },
];

for (const s of SUITES) {
  test(`${s.name}: every ciphertext byte is bound into the shared secret`, () => {
    const kp = s.gen();
    const { ciphertext: ct, sharedSecret: ss } = s.enc(kp.publicKey);
    assert.ok(s.dec(ct, kp.secretKey).equals(ss));
    const seen = new Set<string>();
    let refused = 0;
    for (let i = 0; i < ct.length; i++) {
      const bad = Buffer.from(ct);
      bad[i]! ^= 1 << (i % 8);
      let got: Buffer;
      try {
        got = s.dec(bad, kp.secretKey);
      } catch (e) {
        assert.ok(i >= s.mlkemBytes, `${s.name}: byte ${i} (ML-KEM part) threw ${String(e)}; FIPS 203 requires implicit rejection`);
        refused++;
        continue;
      }
      assert.ok(!got.equals(ss), `${s.name}: flipping byte ${i} of ${ct.length} did not change the shared secret`);
      assert.ok(s.dec(bad, kp.secretKey).equals(got), `${s.name}: byte ${i}: rejection secret is not deterministic`);
      seen.add(got.toString('hex'));
    }
    assert.equal(seen.size + refused, ct.length, `${s.name}: two different modified ciphertexts gave the same secret`);
    assert.equal(ct.length - s.mlkemBytes >= refused, true);
  });
}
