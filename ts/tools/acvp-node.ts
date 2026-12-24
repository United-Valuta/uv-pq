// NIST ACVP vectors (usnistgov/ACVP-Server, pinned commit fetched by CI, not vendored) against the TS backend
// (node:crypto over OpenSSL >= 3.5), i.e. the primitives the UV-PQ TypeScript library ships on.
// Covered: ML-KEM-768/1024 keyGen and decapsulation; ML-DSA-65/87 keyGen and sigVer (pure, external interface,
// with context); SLH-DSA-SHA2-128s/256s sigVer (pure, external interface, with context). Not covered here (node:crypto
// has no derandomised entry points): ML-KEM encapsulation with a given m, deterministic ML-DSA / SLH-DSA sigGen; those
// run in the Rust conformance job. Usage: node tools/acvp-node.ts <ACVP-Server>/gen-val/json-files
import * as fs from 'node:fs';
import * as nc from 'node:crypto';
import { exportRawPublic, rawPrivate, rawPublic, seedPrivate } from '../src/primitives.ts';

const KEM: Record<string, { oid: string; ek: number }> = {
  'ML-KEM-768': { oid: '2.16.840.1.101.3.4.4.2', ek: 1184 },
  'ML-KEM-1024': { oid: '2.16.840.1.101.3.4.4.3', ek: 1568 },
};
const DSA: Record<string, { oid: string; pk: number }> = {
  'ML-DSA-65': { oid: '2.16.840.1.101.3.4.3.18', pk: 1952 },
  'ML-DSA-87': { oid: '2.16.840.1.101.3.4.3.19', pk: 2592 },
};
const SLH: Record<string, string> = { 'SLH-DSA-SHA2-128s': '2.16.840.1.101.3.4.3.20', 'SLH-DSA-SHA2-256s': '2.16.840.1.101.3.4.3.24' };
const SETS = ['ML-KEM-keyGen-FIPS203', 'ML-KEM-encapDecap-FIPS203', 'ML-DSA-keyGen-FIPS204', 'ML-DSA-sigVer-FIPS204', 'SLH-DSA-sigVer-FIPS205'];

type J = Record<string, unknown>;
const hx = (v: unknown): Buffer => Buffer.from(typeof v === 'string' ? v : '', 'hex');
const f = (g: J, t: J, k: string): unknown => (k in t ? t[k] : g[k]);
const der = (tag: number, body: Buffer): Buffer => {
  const n = body.length, len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...len]), body]);
};

type R = 'pass' | `skip:${string}` | `fail:${string}`;
function kem(mode: string, g: J, t: J): R {
  const p = KEM[String(g.parameterSet)];
  if (!p) return 'skip:parameter set not shipped by UV-PQ';
  if (mode === 'keyGen') {
    const ek = exportRawPublic(seedPrivate(p.oid, Buffer.concat([hx(t.d), hx(t.z)])), p.ek);
    return ek.equals(hx(t.ek)) ? 'pass' : 'fail:ek differs';
  }
  if (String(g.function) !== 'decapsulation') return `skip:${String(g.function)} (no derandomised entry point in node:crypto)`;
  let k: Buffer;
  try {
    const dk = hx(f(g, t, 'dk'));
    let sk: nc.KeyObject;
    try { sk = rawPrivate(p.oid, der(0x04, dk)); } // RFC 9935 PrivateKey CHOICE: expandedKey OCTET STRING ("priv-only")
    catch { sk = rawPrivate(p.oid, dk); } // OpenSSL "bare-priv"
    k = nc.decapsulate(sk, hx(t.c));
  } catch (e) { return `fail:decapsulation refused (${(e as Error).message})`; }
  return k.equals(hx(t.k)) ? 'pass' : 'fail:k differs';
}
function dsa(mode: string, g: J, t: J): R {
  const p = DSA[String(g.parameterSet)];
  if (!p) return 'skip:parameter set not shipped by UV-PQ';
  if (mode === 'keyGen') return exportRawPublic(seedPrivate(p.oid, hx(t.seed)), p.pk).equals(hx(t.pk)) ? 'pass' : 'fail:pk differs';
  return sigver(p.oid, g, t);
}
function slh(mode: string, g: J, t: J): R {
  const oid = SLH[String(g.parameterSet)];
  if (!oid) return 'skip:parameter set not shipped by UV-PQ';
  return mode === 'sigVer' ? sigver(oid, g, t) : `skip:${mode}`;
}
function sigver(oid: string, g: J, t: J): R {
  if (String(g.preHash ?? 'pure') !== 'pure') return 'skip:preHash (not used by UV-PQ)';
  if (String(g.signatureInterface) !== 'external' || g.externalMu === true) return 'skip:internal / external-mu interface (not exposed by node:crypto)';
  const want = t.testPassed === true;
  let got = false;
  try {
    got = nc.verify(null, hx(t.message), { key: rawPublic(oid, hx(f(g, t, 'pk'))), context: hx(t.context) }, hx(t.signature));
  } catch { got = false; }
  return got === want ? 'pass' : `fail:verify gave ${got}, expected ${want}`;
}

const dir = process.argv[2];
if (!dir) { console.error('usage: node tools/acvp-node.ts <ACVP-Server>/gen-val/json-files'); process.exit(2); }
let bad = 0;
console.log(`backend: OpenSSL ${process.versions.openssl}, Node ${process.versions.node}`);
for (const set of SETS) {
  const path = `${dir}/${set}/internalProjection.json`;
  if (!fs.existsSync(path)) { console.log(`MISSING ${path}`); bad++; continue; }
  const v = JSON.parse(fs.readFileSync(path, 'utf8')) as J;
  const alg = String(v.algorithm), mode = String(v.mode);
  let pass = 0, fail = 0; const skip = new Map<string, number>();
  for (const g of v.testGroups as J[]) for (const t of g.tests as J[]) {
    const r: R = t.deferred === true ? 'skip:deferred case' : alg === 'ML-KEM' ? kem(mode, g, t) : alg === 'ML-DSA' ? dsa(mode, g, t) : slh(mode, g, t);
    if (r === 'pass') pass++;
    else if (r.startsWith('skip:')) skip.set(r.slice(5), (skip.get(r.slice(5)) ?? 0) + 1);
    else { fail++; if (fail <= 10) console.log(`  FAIL ${set} tg ${String(g.tgId)} tc ${String(t.tcId)}: ${r.slice(5)}`); }
  }
  console.log(`${set}: pass ${pass}, fail ${fail}${[...skip].map(([k, n]) => `, skip ${n} (${k})`).join('')}`);
  if (fail > 0 || pass === 0) bad++;
}
process.exit(bad ? 1 : 0);
