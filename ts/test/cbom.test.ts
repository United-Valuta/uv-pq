// Tests for tools/cbom.ts (CBOM scanner). Builds a small fixture tree in a temp dir; no network.
// uvpq-cbom: ignore-file  (this test embeds fixture source that names many algorithms)
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateCbom, renderSummary, classifyAlgorithm, handbookWeakness, handbookLevel, eccgAcm3 } from '../tools/cbom.ts';

type Comp = {
  type: string; 'bom-ref': string; name: string;
  cryptoProperties?: { assetType: string; algorithmProperties?: Record<string, unknown>; relatedCryptoMaterialProperties?: Record<string, unknown>; certificateProperties?: Record<string, unknown>; protocolProperties?: Record<string, unknown> };
  evidence?: { occurrences: { location: string; line?: number; symbol?: string }[] };
  properties?: { name: string; value: string }[];
};

const SECRET_BODY = 'MIIEowIBAAKCAQEAuvpqFIXTURESECRETBODYDONOTLEAK0123456789abcdef';
let root = '';
let bom: Record<string, unknown>;
let comps: Comp[];

const w = (rel: string, text: string) => {
  const p = join(root, rel);
  mkdirSync(join(p, '..'), { recursive: true });
  writeFileSync(p, text);
};
const byName = (n: string) => comps.find((c) => c.name === n);
const urgency = (c: Comp | undefined) => c?.properties?.find((p) => p.name === 'uvpq:cbom:migrationUrgency')?.value;

before(async () => {
  root = mkdtempSync(join(tmpdir(), 'uvpq-cbom-'));
  w('src/app.ts', [
    "import { createHash, createCipheriv, generateKeyPairSync } from 'node:crypto';",
    "import { seal } from 'uvpq';",
    "const h = createHash('md5');",
    "const c = createCipheriv('aes-256-gcm', key, iv);",
    "const k = generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "const e = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);",
  ].join('\n'));
  w('src/jwt.ts', "import jwt from 'jsonwebtoken';\nconst t = jwt.sign(p, key, { algorithm: 'RS256' });\n");
  w('src/hybrid.ts', "const a = generateKeyPairSync('ml-kem-768');\nconst b = generateKeyPairSync('x25519');\n");
  w('jvm/Main.java', [
    'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");',
    'KeyPairGenerator g = KeyPairGenerator.getInstance("EC");',
    'Signature s = Signature.getInstance("SHA256withECDSA");',
    'Cipher d = Cipher.getInstance("AES");',
  ].join('\n'));
  w('go/main.go', 'package main\nimport (\n  "crypto/sha1"\n  "crypto/ecdh"\n)\n');
  w('py/x.py', 'import hashlib\nh = hashlib.sha384(b"x")\n');
  w('dart/lib.dart', "import 'package:pointycastle/export.dart';\nfinal d = SHA1Digest();\n");
  w('rust/Cargo.lock', '[[package]]\nname = "x25519-dalek"\nversion = "2.0.1"\n');
  w('dart/passport.dart', "import 'package:pointycastle/export.dart';\nfinal s = PSSSigner(RSAEngine(), SHA256Digest(), SHA256Digest());\n");
  w('rust/Cargo.toml', '[package]\nname = "demo"\n[dependencies]\nring = "0.17"\nx25519-dalek = "2"\nml-kem = "0.2"\n');
  w('conf/nginx.conf', 'ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768:X25519;\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;\n');
  w('certs/server.pem', `-----BEGIN RSA PRIVATE KEY-----\n${SECRET_BODY}\n-----END RSA PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\n${SECRET_BODY}\n-----END CERTIFICATE-----\n`);
  // Must never be opened / must be skipped:
  w('.env', "createHash('md4')\n");
  w('.env.local', "createHash('md4')\n");
  w('android/key.properties', "storePassword=createHash('md4')\n");
  w('UnitedValuta-Keys/secret.ts', "createHash('ripemd160')\n");
  w('node_modules/lib/index.js', "createHash('sha224')\n");
  w('dist/out.js', "createHash('sha224')\n");
  w('android/app/release.jks', 'not really a keystore');
  w('big/huge.ts', "createHash('sha3-512');\n" + 'x'.repeat(2 * 1024 * 1024 + 10));
  w('ignored/self.ts', "// uvpq-cbom: ignore-file\ncreateHash('sha224');\n");
  bom = await generateCbom(root, { now: new Date('2026-12-07T00:00:00Z') });
  comps = bom.components as Comp[];
});

after(() => rmSync(root, { recursive: true, force: true }));

test('CycloneDX 1.7 envelope and component structure', () => {
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.7');
  assert.equal(bom.$schema, 'http://cyclonedx.org/schema/bom-1.7.schema.json');
  assert.match(String(bom.serialNumber), /^urn:uuid:[0-9a-f-]{36}$/);
  assert.equal(bom.version, 1);
  const meta = bom.metadata as { timestamp: string; tools: { components: { type: string; name: string }[] }; properties: { name: string; value: string }[] };
  assert.equal(meta.timestamp, '2026-12-07T00:00:00.000Z');
  assert.equal(meta.tools.components[0].name, 'uvpq-cbom');
  assert.ok(meta.properties.some((p) => p.value.includes('NIST IR 8547')), 'cites NIST IR 8547');
  assert.ok(!JSON.stringify(bom).toLowerCase().includes('quantum-proof"') && !/is quantum-proof|are quantum-proof/i.test(JSON.stringify(bom)));
  const refs = new Set<string>();
  const ASSET = new Set(['algorithm', 'certificate', 'protocol', 'related-crypto-material']);
  const PRIM = new Set(['drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'key-wrap', 'other', 'unknown']);
  // Subsets of the 1.7 registry (cryptography-defs.schema.json) that this emitter may produce.
  const FAMILIES = new Set(['3DES', 'AES', 'BLAKE2', 'BLAKE3', 'BLS', 'ChaCha20', 'CMAC', 'DES', 'DSA', 'ECDH', 'ECDSA', 'ECIES', 'EdDSA', 'FFDH', 'HKDF', 'HMAC', 'KMAC', 'LMS', 'MD4', 'MD5', 'ML-DSA', 'ML-KEM', 'PBKDF2', 'Poly1305', 'RC2', 'RC4', 'RSAES-OAEP', 'RSAES-PKCS1', 'RSASSA-PKCS1', 'RSASSA-PSS', 'SHA-1', 'SHA-2', 'SHA-3', 'SLH-DSA', 'XMSS', 'bcrypt']);
  const CURVES = new Set(['nist/P-256', 'nist/P-384', 'nist/P-521', 'secg/secp256k1', 'other/Curve25519', 'other/Curve448', 'other/Ed25519', 'other/Ed448', 'bls/BLS12-381']);
  const DEPRECATED = ['"curve"', '"algorithmRef"', '"subjectPublicKeyRef"', '"cryptoRefArray"', '"signatureAlgorithmRef"'];
  for (const d of DEPRECATED) assert.ok(!JSON.stringify(bom).includes(d + ':'), `no deprecated 1.7 field ${d}`);
  for (const c of comps) {
    assert.ok(c.type && c.name && c['bom-ref'], 'type, name, bom-ref');
    assert.ok(!refs.has(c['bom-ref']), `unique bom-ref ${c['bom-ref']}`);
    refs.add(c['bom-ref']);
    assert.ok(['cryptographic-asset', 'library'].includes(c.type));
    if (c.type === 'cryptographic-asset') {
      assert.ok(ASSET.has(c.cryptoProperties!.assetType), c.cryptoProperties!.assetType);
      const ap = c.cryptoProperties!.algorithmProperties;
      if (ap) {
        assert.ok(PRIM.has(String(ap.primitive)), `primitive ${ap.primitive}`);
        if (ap.algorithmFamily !== undefined) assert.ok(FAMILIES.has(String(ap.algorithmFamily)), `family ${ap.algorithmFamily}`);
        if (ap.ellipticCurve !== undefined) assert.ok(CURVES.has(String(ap.ellipticCurve)), `curve ${ap.ellipticCurve}`);
        if (ap.nistQuantumSecurityLevel !== undefined) assert.ok(Number(ap.nistQuantumSecurityLevel) >= 0 && Number(ap.nistQuantumSecurityLevel) <= 6);
      }
      assert.ok(urgency(c), `urgency on ${c.name}`);
    }
    for (const o of c.evidence?.occurrences ?? []) {
      assert.equal(typeof o.location, 'string');
      for (const k of Object.keys(o)) assert.ok(['location', 'line', 'offset', 'symbol', 'additionalContext'].includes(k), `occurrence field ${k}`);
    }
  }
  // relatedCryptographicAssets targets exist
  let related = 0;
  for (const c of comps) {
    const cp = c.cryptoProperties as Record<string, { relatedCryptographicAssets?: { type: string; ref: string }[] }> | undefined;
    for (const k of ['relatedCryptoMaterialProperties', 'certificateProperties', 'protocolProperties']) {
      for (const r of cp?.[k]?.relatedCryptographicAssets ?? []) {
        assert.deepEqual(Object.keys(r).sort(), ['ref', 'type']);
        assert.ok(refs.has(r.ref), `relatedCryptographicAssets ${r.ref} resolves`);
        related++;
      }
    }
  }
  assert.ok(related > 0, 'at least one relatedCryptographicAssets link');
  // families come from the registry; hybrids get none rather than a guessed one
  assert.equal(byName('MD5')?.cryptoProperties?.algorithmProperties?.algorithmFamily, 'MD5');
  assert.equal(byName('ML-KEM-768')?.cryptoProperties?.algorithmProperties?.algorithmFamily, 'ML-KEM');
  assert.equal(byName('X25519MLKEM768')?.cryptoProperties?.algorithmProperties?.algorithmFamily, undefined);
});

test('detects assets across languages with file:line evidence', () => {
  const md5 = byName('MD5');
  assert.ok(md5);
  assert.deepEqual(md5!.evidence!.occurrences[0], { location: 'src/app.ts', line: 3, symbol: "createHash('md5'", additionalContext: 'js: node:crypto createHash' });
  for (const n of ['AES-256-GCM', 'RSA', 'ECDH', 'EC P-256', 'RSASSA-PKCS1-v1_5', 'DES', 'EC (elliptic curve)', 'ECDSA with SHA-256', 'SHA-1', 'SHA-384', 'ML-KEM-768', 'ML-KEM', 'UV-PQ hybrid (X-Wing / ML-DSA+Ed25519)', 'X25519MLKEM768', '3DES (TDEA)', 'AES-ECB (Java default)'])
    assert.ok(byName(n), `missing ${n}; have: ${comps.map((c) => c.name).join(', ')}`);
  const sha1 = byName('SHA-1')!;
  assert.deepEqual(new Set(sha1.evidence!.occurrences.map((o) => o.location)), new Set(['go/main.go', 'dart/lib.dart']));
  assert.ok(byName('X25519 (hybrid component)'), 'x25519 next to ml-kem in hybrid.ts');
  assert.ok(byName('X25519 (classical fallback)'), 'nginx X25519 after X25519MLKEM768');
  assert.ok(byName('X25519'), 'x25519-dalek crate');
  const libs = comps.filter((c) => c.type === 'library').map((c) => c.name);
  for (const l of ['jsonwebtoken', 'uvpq', 'ring', 'x25519-dalek', 'pointycastle', 'crypto/ecdh']) assert.ok(libs.includes(l), `library ${l}`);
  const tls = comps.find((c) => c.cryptoProperties?.assetType === 'protocol' && c.name.includes('conf/nginx.conf'))!;
  assert.equal(tls.cryptoProperties!.protocolProperties!.type, 'tls');
  assert.equal(tls.cryptoProperties!.protocolProperties!.version, 'TLSv1 TLSv1.2');
  assert.deepEqual(tls.cryptoProperties!.protocolProperties!.cipherSuites, [{ name: 'ECDHE-RSA-AES128-GCM-SHA256' }, { name: 'DES-CBC3-SHA' }]);
  // worst of: TLSv1 enabled (HIGH), hybrid group (OK), DES-CBC3-SHA = RSA key transport (CRITICAL)
  assert.equal(urgency(tls), 'CRITICAL');
  assert.ok(byName('RSA (encryption / key transport)'), 'RSA key transport implied by DES-CBC3-SHA');
});

test('PEM files: header type only, never the body', () => {
  const json = JSON.stringify(bom);
  assert.ok(!json.includes(SECRET_BODY.slice(0, 20)) && !json.includes('SECRETBODY'), 'PEM body leaked into the CBOM');
  const key = comps.find((c) => c.name === 'RSA private key (certs/server.pem)')!;
  assert.equal(key.cryptoProperties!.assetType, 'related-crypto-material');
  assert.equal(key.cryptoProperties!.relatedCryptoMaterialProperties!.type, 'private-key');
  assert.equal(key.cryptoProperties!.relatedCryptoMaterialProperties!.format, 'PEM');
  assert.deepEqual(key.evidence!.occurrences, [{ location: 'certs/server.pem', line: 1, symbol: '-----BEGIN RSA PRIVATE KEY-----', additionalContext: 'PEM header (body not read)' }]);
  const cert = comps.find((c) => c.name === 'X.509 certificate (certs/server.pem)')!;
  assert.equal(cert.cryptoProperties!.assetType, 'certificate');
  assert.equal(cert.evidence!.occurrences[0].line, 4);
  assert.ok(!renderSummary(bom).includes('SECRETBODY'));
});

test('sensitive and excluded files are never scanned', () => {
  const names = comps.map((c) => c.name);
  assert.ok(!names.includes('MD4'), '.env / key.properties must not be opened');
  assert.ok(!names.includes('RIPEMD-160'), 'UnitedValuta-Keys must not be opened');
  assert.ok(!names.includes('SHA-224'), 'node_modules, dist and ignore-marker files are skipped');
  assert.ok(!names.includes('SHA3-512'), 'files > 2 MB are skipped');
  const ks = comps.find((c) => c.name.startsWith('Keystore (JKS, not opened)'))!;
  assert.equal(ks.evidence!.occurrences[0].location, 'android/app/release.jks');
  assert.equal(ks.evidence!.occurrences[0].line, undefined);
  assert.ok(!JSON.stringify(bom).includes('not really a keystore'));
  const p = (n: string) => (bom.metadata as { properties: { name: string; value: string }[] }).properties.find((x) => x.name === `uvpq:cbom:${n}`)?.value;
  assert.equal(p('filesNeverOpened'), '3');
  assert.equal(p('filesSkippedLarge'), '1');
  assert.equal(p('filesIgnoredByMarker'), '1');
  assert.equal(p('keystoresListed'), '1');
});

test('migration urgency classification', () => {
  const u = (raw: string, hint?: Parameters<typeof classifyAlgorithm>[1]) => classifyAlgorithm(raw, hint)?.urgency;
  // quantum-vulnerable key establishment: CRITICAL (harvest-now-decrypt-later)
  assert.equal(u('x25519'), 'CRITICAL');
  assert.equal(u('ECDH'), 'CRITICAL');
  assert.equal(u('RSA-OAEP'), 'CRITICAL');
  assert.equal(u('RSA/ECB/PKCS1Padding', 'cipher-java'), 'CRITICAL');
  assert.equal(u('dh'), 'CRITICAL');
  // signatures and undetermined public keys: HIGH
  assert.equal(u('ed25519'), 'HIGH');
  assert.equal(u('SHA256withECDSA', 'sig'), 'HIGH');
  assert.equal(u('ES256', 'jose'), 'HIGH');
  assert.equal(u('rsa'), 'HIGH');
  // weak symmetric / hash
  assert.equal(u('md5'), 'HIGH');
  assert.equal(u('sha1'), 'HIGH');
  assert.equal(u('des-cbc'), 'HIGH');
  assert.equal(u('rc4'), 'HIGH');
  assert.equal(u('aes-128-gcm'), 'MEDIUM');
  assert.equal(u('aes-256-ecb'), 'HIGH');
  assert.equal(u('hmac-sha1'), 'MEDIUM');
  // adequate
  assert.equal(u('aes-256-gcm'), 'OK');
  assert.equal(u('sha384'), 'OK');
  assert.equal(u('SHA-512'), 'OK');
  assert.equal(u('chacha20-poly1305'), 'OK');
  assert.equal(u('sha256'), 'LOW');
  // post-quantum and hybrid
  assert.equal(u('ml-kem-768'), 'OK');
  assert.equal(u('ML-DSA-65'), 'OK');
  assert.equal(u('slh-dsa-shake-128s'), 'OK');
  assert.equal(u('X25519MLKEM768', 'kex'), 'OK');
  assert.equal(classifyAlgorithm('ml-kem-1024')!.nistQ, 5);
  assert.equal(classifyAlgorithm('aes-256-gcm')!.nistQ, 5);
  assert.equal(classifyAlgorithm('x25519')!.nistQ, 0);
  // in the scanned tree
  assert.equal(urgency(byName('MD5')), 'HIGH');
  assert.equal(urgency(byName('RSA')), 'HIGH');
  assert.equal(urgency(byName('ECDH')), 'CRITICAL');
  assert.equal(urgency(byName('X25519 (hybrid component)')), 'LOW');
  assert.equal(urgency(byName('X25519 (classical fallback)')), 'MEDIUM');
  assert.equal(urgency(byName('SHA-384')), 'OK');
  assert.equal(urgency(byName('AES-256-GCM')), 'OK');
  assert.equal(urgency(byName('ML-KEM-768')), 'OK');
  assert.equal(urgency(byName('UV-PQ hybrid (X-Wing / ML-DSA+Ed25519)')), 'OK');
  assert.equal(urgency(byName('X.509 certificate (certs/server.pem)')), 'HIGH');
  // ordering: most urgent first
  const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'OK'];
  const seq = comps.filter((c) => c.type === 'cryptographic-asset').map((c) => order.indexOf(urgency(c)!));
  assert.deepEqual(seq, [...seq].sort((a, b) => a - b));
});

test('summary mode renders counts and the NIST IR 8547 basis', () => {
  const s = renderSummary(bom);
  assert.match(s, /assets by urgency: CRITICAL \d+ {2}HIGH \d+/);
  assert.match(s, /NIST IR 8547/);
  assert.match(s, /src\/app\.ts:3/);
  assert.match(s, /not a compliance verdict/);
});

test('lockfile entries are presence, not use: capped at HIGH and named as lockfile dependency', () => {
  const c = byName('X25519 (lockfile dependency)');
  assert.ok(c, 'x25519-dalek in Cargo.lock');
  assert.equal(urgency(c), 'HIGH');
  assert.equal(urgency(byName('X25519')), 'CRITICAL', 'Cargo.toml direct dependency stays CRITICAL');
});

test('RSAEngine inside a signer is not reported as RSA encryption', () => {
  const enc = comps.filter((x) => x.name.includes('(encryption / key transport)') && JSON.stringify(x).includes('passport.dart'));
  assert.equal(enc.length, 0);
});

test('framework mapping: NL handbook, EU roadmap, ECCG ACM v3 (A7 / A9)', () => {
  const d = (raw: string, hint?: Parameters<typeof classifyAlgorithm>[1]) => classifyAlgorithm(raw, hint)!;
  assert.equal(handbookWeakness(d('x25519')), '2');
  assert.equal(handbookWeakness(d('ML-KEM-768')), '0');
  assert.equal(handbookWeakness(d('X25519MLKEM768')), '0');
  assert.match(handbookLevel(d('ML-KEM-1024'))!, /^recommended/);
  assert.match(handbookLevel(d('ML-DSA-65'))!, /^acceptable/);
  assert.match(eccgAcm3(d('SecP256r1MLKEM768'))!, /^R: TLS 1.3/);
  assert.match(eccgAcm3(d('ML-KEM-768'))!, /shall be combined/);
  assert.match(eccgAcm3(d('SLH-DSA-SHA2-128s'))!, /^not agreed/);
  assert.match(eccgAcm3(d('SLH-DSA-SHA2-256s'))!, /^R, standalone/);
  assert.match(eccgAcm3(d('ed25519'))!, /^A \(admissible\)/);
  assert.equal(eccgAcm3(d('ML-KEM-512')), undefined); // not named by ACM v3: no verdict, not "not agreed"
  const x = comps.find((c) => c.name.startsWith('X25519') && c.properties?.some((p) => p.name === 'uvpq:cbom:quantumStatus' && p.value === 'quantum-vulnerable'));
  assert.ok(x, 'fixture has a quantum-vulnerable X25519 component');
  assert.ok(x!.properties!.some((p) => p.name === 'uvpq:cbom:euRoadmap' && /31-12-2030/.test(p.value)));
  const refs = (bom.metadata as { properties: { name: string; value: string }[] }).properties.filter((p) => p.name === 'uvpq:cbom:reference').map((p) => p.value).join(' ');
  for (const s of ['ECCG Agreed Cryptographic Mechanisms v3.0', 'PQC Migration Handbook', 'Coordinated Implementation Roadmap']) assert.ok(refs.includes(s), s);
});
