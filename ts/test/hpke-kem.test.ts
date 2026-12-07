// KEM-layer equality with draft-ietf-hpke-pq-05 Appendix A: HPKE KEM 0x0051 = UV-PQ 0x0002
// (MLKEM1024-P384) and HPKE KEM 0x647a = UV-PQ 0x0001 (X-Wing). KEM only, not HPKE envelopes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mlkem1024p384Decapsulate, mlkem1024p384KeyPairDerand, xwingDecapsulate, xwingKeyPairDerand } from '../src/kem.ts';

const V = JSON.parse(readFileSync(new URL('../../vectors/hpke-pq-05-kem-vectors.json', import.meta.url), 'utf8'));
const hex = (s: string) => Buffer.from(s, 'hex');

test('draft-ietf-hpke-pq-05 KEM vectors: public key and shared secret byte-exact', () => {
  assert.equal(V.vectors.length, 3);
  for (const [i, v] of V.vectors.entries()) {
    const p384 = v.uvpq_kem_suite === 2;
    const kp = p384 ? mlkem1024p384KeyPairDerand(hex(v.seed)) : xwingKeyPairDerand(hex(v.seed));
    assert.equal(kp.publicKey.toString('hex'), v.public_key, `pk #${i} (HPKE kem ${v.hpke_kem_id})`);
    const ss = p384 ? mlkem1024p384Decapsulate(hex(v.ciphertext), hex(v.seed)) : xwingDecapsulate(hex(v.ciphertext), hex(v.seed));
    assert.equal(ss.toString('hex'), v.shared_secret, `ss #${i} (HPKE kem ${v.hpke_kem_id})`);
  }
});
