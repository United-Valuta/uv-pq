// Cross-implementation fixture for the RFC 10073 composite export (R-06): the TS reference
// makes keys and signatures; rust/uvpq/tests/research.rs must re-derive the same public keys
// and accept exactly the valid signatures. Run: node tools/gen-composite-vectors.ts
import { writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';

const A = uv.MLDSA65_ED25519_SHA512;
const m = Buffer.from('The quick brown fox jumps over the lazy dog.');
const cases = [Buffer.alloc(0), Buffer.from('uv-interop/rfc10073')].map((ctx) => {
  const kp = uv.compositeGenerate();
  const s = uv.compositeSign(kp, m, ctx);
  const bad = Buffer.from(s);
  bad[100] ^= 1;
  return { ctx: ctx.toString('hex'), sk: kp.secretKey.toString('hex'), pk: kp.publicKey.toString('hex'), s: s.toString('hex'), sBad: bad.toString('hex') };
});
writeFileSync(new URL('../../vectors/uvpq-composite-rfc10073-crosscheck.json', import.meta.url), JSON.stringify({
  description: 'UV-PQ RFC 10073 id-MLDSA65-Ed25519-SHA512 export: TS-made keys/signatures for the Rust core. Not the RFC\'s own vectors.',
  algorithm: A.name, oid: A.oid, m: m.toString('hex'), cases,
}, null, 1) + '\n');
console.log('wrote', cases.length, 'cases');
