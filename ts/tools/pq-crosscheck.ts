// Consumes raw ML-KEM / ML-DSA / SLH-DSA cases made by another implementation (liboqs, Go
// crypto/mlkem, the Rust core) and checks them with OpenSSL 3.5 (this library's backend).
// Same JSON shape as vectors/liboqs-0.16.0-crosscheck.json. Raw primitives only, not the
// UV-PQ envelope format. Exit 1 on any mismatch.
//   node tools/pq-crosscheck.ts consume <in.json>
import * as nc from 'node:crypto';
import { readFileSync } from 'node:fs';
import { exportRawPublic, rawPrivate, rawPublic, seedPrivate } from '../src/primitives.ts';

const KEM: Record<string, [string, number]> = {
  ml_kem_768: ['2.16.840.1.101.3.4.4.2', 1184],
  ml_kem_1024: ['2.16.840.1.101.3.4.4.3', 1568],
};
const SIG: Record<string, [string, number]> = {
  ml_dsa_65: ['2.16.840.1.101.3.4.3.18', 1952],
  ml_dsa_87: ['2.16.840.1.101.3.4.3.19', 2592],
  slh_dsa_pure_sha2_128s: ['2.16.840.1.101.3.4.3.20', 32],
};
const h = (s: string) => Buffer.from(s, 'hex');

const [mode, file] = process.argv.slice(2);
if (mode !== 'consume' || !file) {
  console.error('usage: node tools/pq-crosscheck.ts consume <in.json>');
  process.exit(2);
}
const v = JSON.parse(readFileSync(file, 'utf8'));
let n = 0;
let failed = 0;
const check = (alg: string, fn: () => string[]) => {
  n++;
  let bad: string[];
  try {
    bad = fn();
  } catch (e) {
    bad = [`exception: ${(e as Error).message}`];
  }
  if (bad.length) {
    failed++;
    console.log(`FAIL case ${n} ${alg}: ${bad.join('; ')}`);
  }
};

for (const c of v.kem ?? []) {
  check(c.alg, () => {
    const bad: string[] = [];
    const [oid, pkLen] = KEM[c.alg] ?? (() => { throw new Error('unknown alg'); })();
    const sk = seedPrivate(oid, h(c.dz));
    if (exportRawPublic(sk, pkLen).toString('hex') !== c.pk) bad.push('keygen(d||z): pk differs');
    rawPublic(oid, h(c.pk)); // import must succeed (throws otherwise)
    if (nc.decapsulate(sk, h(c.ct)).toString('hex') !== c.ss) bad.push('decaps: ss differs');
    const t = h(c.ct);
    t[t.length >> 1] ^= 1;
    if (nc.decapsulate(sk, t).toString('hex') === c.ss) bad.push('implicit rejection on tampered ct');
    return bad;
  });
}
for (const c of v.sig ?? []) {
  check(c.alg, () => {
    const bad: string[] = [];
    const [oid, pkLen] = SIG[c.alg] ?? (() => { throw new Error('unknown alg'); })();
    if (c.xi && exportRawPublic(seedPrivate(oid, h(c.xi)), pkLen).toString('hex') !== c.pk) bad.push('keygen(xi): pk differs');
    if (c.sk && exportRawPublic(rawPrivate(oid, h(c.sk)), pkLen).toString('hex') !== c.pk) bad.push('pk from sk differs');
    const pub = rawPublic(oid, h(c.pk));
    if (!nc.verify(null, h(c.msg), { key: pub, context: h(c.ctx) }, h(c.sig))) bad.push('signature rejected');
    const t = h(c.sig);
    t[t.length >> 1] ^= 1;
    if (nc.verify(null, h(c.msg), { key: pub, context: h(c.ctx) }, t)) bad.push('tampered signature accepted');
    return bad;
  });
}
const producer = v.producer ?? v.liboqs ?? 'unknown';
console.log(`OpenSSL ${process.versions.openssl} consumed ${file} (producer ${producer}): ${n - failed}/${n} cases agree`);
process.exit(failed || n === 0 ? 1 : 0);
