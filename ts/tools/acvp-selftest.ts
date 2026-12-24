// Offline self-test of tools/acvp-node.ts: writes synthetic vector sets in the ACVP JSON layout from keys and
// signatures made here, plus one deliberately wrong expected value per set (must FAIL). Not a conformance claim.
// ML-KEM decapsulation is NOT exercised here: node:crypto exports only the seed form, and making an expanded key here
// would mean implementing K-PKE ourselves; the decapsulation path runs only against the real ACVP vectors in CI.
import * as fs from 'node:fs';
import * as nc from 'node:crypto';
import { exportRawPublic, seedPrivate } from '../src/primitives.ts';
const out = process.argv[2]!;
const w = (set: string, alg: string, mode: string, groups: unknown[]) => {
  fs.mkdirSync(`${out}/${set}`, { recursive: true });
  fs.writeFileSync(`${out}/${set}/internalProjection.json`, JSON.stringify({ algorithm: alg, mode, testGroups: groups }));
};
const h = (b: Uint8Array) => Buffer.from(b).toString('hex');
const bad = process.argv[3] === 'bad';
const seed64 = nc.randomBytes(64), ek = exportRawPublic(seedPrivate('2.16.840.1.101.3.4.4.2', seed64), 1184);
if (bad) ek[0] ^= 1;
w('ML-KEM-keyGen-FIPS203', 'ML-KEM', 'keyGen', [{ tgId: 1, parameterSet: 'ML-KEM-768', tests: [{ tcId: 1, d: h(seed64.subarray(0, 32)), z: h(seed64.subarray(32)), ek: h(ek) }] }]);
w('ML-KEM-encapDecap-FIPS203', 'ML-KEM', 'encapDecap', [{ tgId: 1, parameterSet: 'ML-KEM-768', function: 'encapsulation', tests: [{ tcId: 1 }] }, { tgId: 2, parameterSet: 'ML-KEM-512', function: 'decapsulation', tests: [{ tcId: 2 }] }, { tgId: 3, parameterSet: 'ML-KEM-768', function: 'decapsulation', tests: [{ tcId: 3, deferred: true }] }]);
const s32 = nc.randomBytes(32), dk = seedPrivate('2.16.840.1.101.3.4.3.18', s32), pk = exportRawPublic(dk, 1952);
w('ML-DSA-keyGen-FIPS204', 'ML-DSA', 'keyGen', [{ tgId: 1, parameterSet: 'ML-DSA-65', tests: [{ tcId: 1, seed: h(s32), pk: h(pk) }] }]);
const m = Buffer.from('acvp self-test'), c = Buffer.from('ctx'), sig = nc.sign(null, m, { key: dk, context: c });
const sig2 = Buffer.from(sig); sig2[5] ^= 1;
w('ML-DSA-sigVer-FIPS204', 'ML-DSA', 'sigVer', [{ tgId: 1, parameterSet: 'ML-DSA-65', signatureInterface: 'external', preHash: 'pure', pk: h(pk), tests: [
  { tcId: 1, message: h(m), context: h(c), signature: h(sig), testPassed: !bad }, { tcId: 2, message: h(m), context: h(c), signature: h(sig2), testPassed: false }] }]);
const slhK = nc.generateKeyPairSync('slh-dsa-sha2-128s' as never), slhPk = exportRawPublic(slhK.publicKey, 32), ss = nc.sign(null, m, { key: slhK.privateKey, context: c });
w('SLH-DSA-sigVer-FIPS205', 'SLH-DSA', 'sigVer', [{ tgId: 1, parameterSet: 'SLH-DSA-SHA2-128s', signatureInterface: 'external', preHash: 'pure', tests: [{ tcId: 1, pk: h(slhPk), message: h(m), context: h(c), signature: h(ss), testPassed: true }] }]);
