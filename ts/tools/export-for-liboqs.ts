// Writes OpenSSL-produced ML-KEM / ML-DSA / SLH-DSA outputs for liboqs to check
// (reverse direction of test/crosscheck.test.ts). Usage: node tools/export-for-liboqs.ts <out.json>
import * as nc from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { exportRawPublic, seedPrivate } from '../src/primitives.ts';

const out: { kem: unknown[]; sig: unknown[] } = { kem: [], sig: [] };
for (const [alg, oid, pkLen] of [['ml_kem_768', '2.16.840.1.101.3.4.4.2', 1184], ['ml_kem_1024', '2.16.840.1.101.3.4.4.3', 1568]] as const) {
  for (let i = 0; i < 4; i++) {
    const dz = nc.randomBytes(64);
    const sk = seedPrivate(oid, dz);
    const { sharedKey, ciphertext } = nc.encapsulate(nc.createPublicKey(sk));
    out.kem.push({ alg, dz: dz.toString('hex'), pk: exportRawPublic(sk, pkLen).toString('hex'), ct: ciphertext.toString('hex'), ss: sharedKey.toString('hex') });
  }
}
for (const [alg, type, pkLen] of [['ml_dsa_65', 'ml-dsa-65', 1952], ['ml_dsa_87', 'ml-dsa-87', 2592], ['slh_dsa_pure_sha2_128s', 'slh-dsa-sha2-128s', 32]] as const) {
  for (let i = 0; i < 2; i++) {
    const k = nc.generateKeyPairSync(type as 'ml-dsa-65');
    const msg = nc.randomBytes(77 + i);
    const ctx = Buffer.from(`UVPQ-SIG-${alg}`);
    const sig = nc.sign(null, msg, { key: k.privateKey, context: ctx });
    out.sig.push({ alg, pk: exportRawPublic(k.publicKey, pkLen).toString('hex'), msg: msg.toString('hex'), ctx: ctx.toString('hex'), sig: sig.toString('hex') });
  }
}
writeFileSync(process.argv[2], JSON.stringify(out));
console.log(`wrote ${out.kem.length} KEM + ${out.sig.length} signature cases`);
