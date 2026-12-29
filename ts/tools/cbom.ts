// uvpq-cbom: free Cryptography Bill of Materials (CBOM) scanner. Emits CycloneDX 1.7.
// uvpq-cbom: ignore-file  (this file's rule tables name every algorithm; scanning it would only report itself)
//   node tools/cbom.ts <dir> [--tls host[:port] ...] [--out cbom.json] [--summary]
// Read-only, static and heuristic. It finds cryptographic algorithms, libraries, TLS settings,
// certificates and key files in a source tree and gives each a post-quantum migration urgency
// based on NIST IR 8547 (quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035).
// Safety rules:
//   - never opens .env*, *.jks / keystores (listed by name only), key.properties, or anything under UnitedValuta-Keys;
//   - PEM blocks: only the "-----BEGIN <TYPE>-----" header type is recorded, never the body;
//   - skips node_modules, target, build, dist, .git (and a few other generated folders) and files > 2 MB;
//   - one file in memory at a time.
// This tool does not certify anything and makes no claim that a system is "quantum-proof".
// A file whose first 10 lines contain the ignore marker (see line 2) is skipped and counted in the metadata.
import { readdirSync, statSync, readFileSync, writeFileSync, type Dirent } from 'node:fs';
import { join, relative, resolve, extname, basename, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { scan as probeTls } from './scan.ts';

// ---------------------------------------------------------------- algorithm catalogue

export type Urgency = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'OK' | 'UNKNOWN';
type Primitive = 'drbg' | 'mac' | 'block-cipher' | 'stream-cipher' | 'signature' | 'hash' | 'pke' | 'xof' | 'kdf'
  | 'key-agree' | 'kem' | 'ae' | 'combiner' | 'other' | 'unknown';
type QStatus = 'quantum-vulnerable' | 'post-quantum' | 'pq-hybrid' | 'symmetric' | 'classically-weak' | 'unknown';
type Hint = 'any' | 'hash' | 'cipher' | 'cipher-java' | 'sig' | 'kex' | 'pke' | 'keygen' | 'curve' | 'jose';

export interface AlgDef {
  name: string;
  primitive: Primitive;
  q: QStatus;
  urgency: Urgency;
  why: string;
  param?: string;
  curve?: string;
  mode?: string;
  padding?: string;
  classical?: number;
  nistQ?: number;
}

export const URGENCY_ORDER: Urgency[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'OK'];
const rank = (u: Urgency) => URGENCY_ORDER.indexOf(u);
const worst = (a: Urgency, b: Urgency) => (rank(a) <= rank(b) ? a : b);

const IR8547 = 'NIST IR 8547 (final, Oct 2026): quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035';
const R = {
  kex: `Quantum-vulnerable key establishment (Shor). Data or traffic recorded today can be decrypted later (harvest-now-decrypt-later). ${IR8547}. Migrate to ML-KEM or a hybrid such as X25519MLKEM768 / X-Wing.`,
  sig: `Quantum-vulnerable signature (Shor). Not exposed to harvest-now-decrypt-later, but forgeable once a cryptographically relevant quantum computer exists; long-lived roots, firmware and ledger keys first. ${IR8547}. Migrate to ML-DSA / SLH-DSA or a hybrid.`,
  pk: `Quantum-vulnerable public-key algorithm; whether it signs or establishes keys was not determined statically (if it protects stored or transmitted secrets, treat as CRITICAL). ${IR8547}.`,
  pq: 'Post-quantum algorithm standardised by NIST (FIPS 203 / 204 / 205). No known quantum attack; implementation quality is not assessed by this scan.',
  hybrid: 'Hybrid post-quantum construction (classical + ML-KEM / ML-DSA). NIST IR 8547 accommodates hybrids and describes them as typically temporary. Secure while either half holds, if the combiner is correct.',
  uvpq: 'UV-PQ v1 hybrid suites (X-Wing = ML-KEM-768 + X25519; MLKEM1024-P384 = ML-KEM-1024 + P-384; ML-DSA / SLH-DSA + Ed25519 composite signatures). Preview, not independently audited.',
  sym256: '256-bit symmetric key or 384+-bit hash: adequate against known quantum attacks (Grover gives at most a square-root speed-up).',
  aes128: 'AES-128: NIST PQC category 1 and still approved in NIST IR 8547, but Grover reduces the margin; for data that must stay confidential for decades prefer AES-256 (CNSA 2.0 requires AES-256).',
  aesUnknown: 'AES with key size not determined statically; assumed 128-bit until shown otherwise. Prefer AES-256 for long-term data.',
  aes192: 'AES-192: NIST PQC category 3; adequate, AES-256 preferred for uniformity.',
  ecb: 'ECB mode leaks plaintext patterns (classical weakness, independent of quantum). Use an AEAD mode (GCM, or ChaCha20-Poly1305).',
  sha256: 'SHA-256-class hash: NIST PQC category 2 for collisions and still approved. Fine for most uses; prefer SHA-384+ for long-term integrity.',
  bit112: '112-bit security strength: NIST IR 8547 disallows 112-bit symmetric security after 2030.',
  sha1: 'SHA-1: practical collisions exist; NIST IR 8547 disallows SHA-1 after 2030. Replace now (HMAC/legacy use: MEDIUM).',
  md5: 'MD5 / MD4: collisions are trivial. Classically broken; replace now.',
  des: 'DES: 56-bit key, classically broken. Replace now.',
  tdea: 'Triple-DES (TDEA): 64-bit block (Sweet32); NIST disallowed TDEA encryption after 2023 (SP 800-131A Rev. 2). Replace now.',
  rc4: 'RC4 / RC2: classically broken stream/block cipher (RFC 7465 prohibits RC4 in TLS). Replace now.',
  block64: '64-bit block cipher (Blowfish / CAST5 / IDEA): birthday-bound attacks on large volumes (Sweet32). Replace with AES-256-GCM.',
  hmacWeak: 'HMAC with SHA-1 / MD5 / SHA-224: not broken as a MAC, but on the NIST deprecation path; move to HMAC-SHA-256 or better.',
  hmac256: 'HMAC-SHA-256: approved; quantum attacks give at most a square-root speed-up on the key. Fine; HMAC-SHA-384/512 for long-term.',
  kdfWeak: 'Key derivation; strength depends on the underlying hash and parameters (iterations / memory). Review parameters.',
  kdfOk: 'Memory-hard password hashing / KDF; no specific quantum concern beyond the underlying primitives.',
  rng: 'Cryptographically secure random number generator; no quantum concern.',
  unknown: 'Detected, but the algorithm could not be determined statically. Review manually.',
};

const def = (name: string, primitive: Primitive, q: QStatus, urgency: Urgency, why: string, extra: Partial<AlgDef> = {}): AlgDef =>
  ({ name, primitive, q, urgency, why, ...extra });

interface Curve { curve: string; bits: number }
function curveOf(c: string): Curve | null {
  if (/secp256k1|k256/.test(c)) return { curve: 'secp256k1', bits: 128 };
  if (/prime256v1|secp256r1|nistp256|p256/.test(c)) return { curve: 'P-256', bits: 128 };
  if (/secp384r1|nistp384|p384/.test(c)) return { curve: 'P-384', bits: 192 };
  if (/secp521r1|nistp521|p521/.test(c)) return { curve: 'P-521', bits: 256 };
  const bp = c.match(/brainpoolp(\d+)/);
  if (bp) return { curve: `brainpoolP${bp[1]}r1`, bits: Math.floor(parseInt(bp[1], 10) / 2) };
  return null;
}

function hashDef(c: string): AlgDef | null {
  const H = (name: string, urgency: Urgency, why: string, classical?: number, nistQ?: number, primitive: Primitive = 'hash') =>
    def(name, primitive, urgency === 'HIGH' ? 'classically-weak' : 'symmetric', urgency, why, { classical, nistQ });
  let m = c.match(/^sha3(224|256|384|512)/);
  if (m) {
    const n = parseInt(m[1], 10);
    return n >= 384 ? H(`SHA3-${n}`, 'OK', R.sym256, n / 2, n === 384 ? 4 : undefined)
      : n === 256 ? H('SHA3-256', 'LOW', R.sha256, 128, 2) : H('SHA3-224', 'MEDIUM', R.bit112, 112);
  }
  m = c.match(/^shake(128|256)/);
  if (m) return H(`SHAKE${m[1]}`, m[1] === '256' ? 'OK' : 'LOW', m[1] === '256' ? R.sym256 : R.sha256, undefined, undefined, 'xof');
  if (/^sha512(256|224)/.test(c)) return H(`SHA-512/${c.slice(6, 9)}`, c.slice(6, 9) === '256' ? 'LOW' : 'MEDIUM', c.slice(6, 9) === '256' ? R.sha256 : R.bit112);
  if (/^sha2?512/.test(c)) return H('SHA-512', 'OK', R.sym256, 256);
  if (/^sha2?384/.test(c)) return H('SHA-384', 'OK', R.sym256, 192, 4);
  if (/^sha2?256/.test(c) || c === 'sha2') return H('SHA-256', 'LOW', R.sha256, 128, 2);
  if (/^sha2?224/.test(c)) return H('SHA-224', 'MEDIUM', R.bit112, 112);
  if (/^sha1/.test(c) || c === 'sha') return H('SHA-1', 'HIGH', R.sha1, undefined, 0);
  if (/^md[245]/.test(c)) return H(c.slice(0, 3).toUpperCase(), 'HIGH', R.md5, undefined, 0);
  if (/^ripemd160/.test(c)) return H('RIPEMD-160', 'MEDIUM', 'RIPEMD-160: 80-bit collision resistance; not NIST-approved. Prefer SHA-256+.', 80);
  if (/^blake2b/.test(c)) return H('BLAKE2b', 'OK', R.sym256, 256);
  if (/^blake2s/.test(c)) return H('BLAKE2s', 'LOW', R.sha256, 128);
  if (/^blake3/.test(c)) return H('BLAKE3', 'LOW', R.sha256, 128);
  if (/^keccak/.test(c)) return H('Keccak-256', 'LOW', R.sha256, 128);
  if (/^sm3/.test(c)) return H('SM3', 'LOW', R.sha256, 128);
  return null;
}

const JOSE: Record<string, string> = {
  HS256: 'hmac-sha256', HS384: 'hmac-sha384', HS512: 'hmac-sha512',
  RS256: 'rsassa-pkcs1', RS384: 'rsassa-pkcs1', RS512: 'rsassa-pkcs1',
  PS256: 'rsa-pss', PS384: 'rsa-pss', PS512: 'rsa-pss',
  ES256: 'ecdsa-p256', ES384: 'ecdsa-p384', ES512: 'ecdsa-p521', ES256K: 'ecdsa-secp256k1', EdDSA: 'ed25519',
  'RSA-OAEP': 'rsa-oaep', 'RSA-OAEP-256': 'rsa-oaep', RSA1_5: 'rsa-pkcs1-encryption',
  'ECDH-ES': 'ecdh', A128GCM: 'aes-128-gcm', A192GCM: 'aes-192-gcm', A256GCM: 'aes-256-gcm', A128KW: 'aes-128-kw', A256KW: 'aes-256-kw',
  'ML-DSA-44': 'ml-dsa-44', 'ML-DSA-65': 'ml-dsa-65', 'ML-DSA-87': 'ml-dsa-87',
};

/** Map an algorithm string found in code/config to a catalogue entry. Returns null if not recognised. */
export function classifyAlgorithm(raw: string, hint: Hint = 'any'): AlgDef | null {
  if (hint === 'jose') {
    const base = raw.startsWith('ECDH-ES') ? 'ECDH-ES' : raw;
    const j = JOSE[base];
    return j ? classifyAlgorithm(j, base.startsWith('ECDH') || base.startsWith('RSA') ? 'kex' : 'sig') : null;
  }
  const s = raw.trim().toLowerCase();
  const c = s.replace(/[^a-z0-9]/g, '');
  if (!c) return null;
  const digits = (re: RegExp) => c.match(re)?.[1];

  // --- post-quantum and hybrids
  if (/x25519mlkem768|x25519kyber768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768x25519/.test(c))
    return def(c.includes('kyber') ? 'X25519Kyber768 (draft)' : c.includes('secp384') ? 'SecP384r1MLKEM1024' : c.includes('secp256') ? 'SecP256r1MLKEM768' : 'X25519MLKEM768',
      'key-agree', 'pq-hybrid', c.includes('kyber') ? 'LOW' : 'OK',
      c.includes('kyber') ? 'Pre-standard Kyber draft hybrid; migrate to X25519MLKEM768.' : R.hybrid, { nistQ: c.includes('1024') ? 5 : 3 });
  if (c.includes('xwing')) return def('X-Wing', 'kem', 'pq-hybrid', 'OK', R.hybrid, { param: 'ML-KEM-768+X25519', nistQ: 3 });
  if (/mlkem1024p384/.test(c)) return def('MLKEM1024-P384', 'kem', 'pq-hybrid', 'OK', R.hybrid, { param: 'ML-KEM-1024+P-384', nistQ: 5 });
  if (c.startsWith('mlkem') || c.startsWith('kyber') || c.startsWith('idalgmlkem')) {
    const n = digits(/(512|768|1024)/);
    return def(n ? `ML-KEM-${n}` : 'ML-KEM', 'kem', 'post-quantum', 'OK', R.pq, { param: n, nistQ: n === '512' ? 1 : n === '768' ? 3 : n === '1024' ? 5 : undefined });
  }
  if (c.startsWith('mldsa') || c.startsWith('dilithium')) {
    let n = digits(/(44|65|87)/);
    if (!n && c.startsWith('dilithium')) n = ({ '2': '44', '3': '65', '5': '87' } as Record<string, string>)[c.slice(9, 10)];
    return def(n ? `ML-DSA-${n}` : 'ML-DSA', 'signature', 'post-quantum', 'OK', R.pq, { param: n, nistQ: n === '44' ? 2 : n === '65' ? 3 : n === '87' ? 5 : undefined });
  }
  if (c.startsWith('slhdsa') || c.startsWith('sphincs')) {
    const n = digits(/(128|192|256)/);
    const p = s.replace(/^(slh-?dsa|sphincs\+?)[-_]?/i, '').toUpperCase().replace(/(\d+)([SF])$/, (_m, a: string, b: string) => a + b.toLowerCase());
    return def(p ? `SLH-DSA-${p}` : 'SLH-DSA', 'signature', 'post-quantum', 'OK', R.pq, { param: p || undefined, nistQ: n === '128' ? 1 : n === '192' ? 3 : n === '256' ? 5 : undefined });
  }
  if (c.startsWith('falcon') || c.startsWith('fndsa'))
    return def('FN-DSA (Falcon)', 'signature', 'post-quantum', 'OK', `${R.pq} FN-DSA (FIPS 206) was still a draft at the time of writing.`, { nistQ: c.includes('1024') ? 5 : 1 });
  if (c.startsWith('dhkem'))
    return def('DHKEM (X25519/P-256, HPKE)', 'kem', 'quantum-vulnerable', 'CRITICAL', R.kex, { nistQ: 0 });
  if (c === 'csprng' || c === 'random')
    return def('CSPRNG', 'drbg', 'symmetric', 'OK', R.rng);

  // --- signature combos: SHA256withRSA, ecdsa-with-SHA256, RSA-SHA256
  let m = c.match(/^(sha3?\d*|md5|md2)with(rsa|ecdsa|dsa|plainecdsa|cvcecdsa)/) || c.match(/^(?:id)?(rsa|ecdsa|dsa)(?:with)?(sha3?\d+|sha1|md5)/);
  if (m) {
    const keyPart = /rsa|ecdsa|dsa/.test(m[1]) && !/^sha|^md/.test(m[1]) ? m[1] : m[2];
    const hashPart = keyPart === m[1] ? m[2] : m[1];
    const h = hashDef(hashPart);
    const key = keyPart.includes('ecdsa') ? 'ECDSA' : keyPart === 'dsa' ? 'DSA' : 'RSA';
    const curve = curveOf(c);
    return def(`${key}${curve ? ' ' + curve.curve : ''} with ${h?.name ?? hashPart.toUpperCase()}`, 'signature', 'quantum-vulnerable', 'HIGH',
      h && h.urgency === 'HIGH' ? `${R.sig} The hash (${h.name}) is also classically weak.` : R.sig,
      { curve: curve?.curve, nistQ: 0, padding: key === 'RSA' ? (c.includes('pss') ? 'other' : 'pkcs1v15') : undefined });
  }

  // --- Edwards / Montgomery
  if (c === 'ed25519') return def('Ed25519', 'signature', 'quantum-vulnerable', 'HIGH', R.sig, { curve: 'Curve25519', classical: 128, nistQ: 0 });
  if (c === 'eddsa') return def('EdDSA (Ed25519/Ed448)', 'signature', 'quantum-vulnerable', 'HIGH', R.sig, { nistQ: 0 });
  if (c === 'ed448') return def('Ed448', 'signature', 'quantum-vulnerable', 'HIGH', R.sig, { curve: 'Curve448', classical: 224, nistQ: 0 });
  if (c === 'x25519' || c.startsWith('curve25519') || c === 'x25519dalek') return def('X25519', 'key-agree', 'quantum-vulnerable', 'CRITICAL', R.kex, { curve: 'Curve25519', classical: 128, nistQ: 0 });
  if (c === 'x448') return def('X448', 'key-agree', 'quantum-vulnerable', 'CRITICAL', R.kex, { curve: 'Curve448', classical: 224, nistQ: 0 });
  if (c === 'xdh') return def('XDH (X25519/X448)', 'key-agree', 'quantum-vulnerable', 'CRITICAL', R.kex, { nistQ: 0 });

  // --- RSA
  if (c.startsWith('rsa') || c.startsWith('rsassa') || c === 'oaep' || c === 'pss') {
    const bits = digits(/(1024|2048|3072|4096|8192)/);
    const cl = bits === '1024' ? 80 : bits === '2048' ? 112 : bits === '3072' ? 128 : undefined;
    const weak = bits === '1024' ? ' RSA-1024 is also classically weak (80-bit).' : '';
    if (c.includes('oaep')) return def('RSA-OAEP', 'pke', 'quantum-vulnerable', 'CRITICAL', R.kex + weak, { padding: 'oaep', param: bits, classical: cl, nistQ: 0 });
    if (c.startsWith('rsapss') || c.startsWith('rsassapss') || c === 'pss') return def('RSA-PSS', 'signature', 'quantum-vulnerable', 'HIGH', R.sig + weak, { param: bits, classical: cl, nistQ: 0, padding: 'other' });
    if (c.startsWith('rsassapkcs1') || c.startsWith('rsapkcs1sha') || (c.startsWith('rsapkcs1') && hint === 'sig'))
      return def('RSASSA-PKCS1-v1_5', 'signature', 'quantum-vulnerable', 'HIGH', R.sig + weak, { padding: 'pkcs1v15', param: bits, classical: cl, nistQ: 0 });
    const nm = bits ? `RSA-${bits}` : 'RSA';
    if (hint === 'kex' || hint === 'pke' || hint === 'cipher' || hint === 'cipher-java' || c.includes('encryption'))
      return def(`${nm} (encryption / key transport)`, 'pke', 'quantum-vulnerable', 'CRITICAL', R.kex + weak, { param: bits, classical: cl, nistQ: 0, padding: c.includes('pkcs1') ? 'pkcs1v15' : undefined });
    if (hint === 'sig') return def(`${nm} signature`, 'signature', 'quantum-vulnerable', 'HIGH', R.sig + weak, { param: bits, classical: cl, nistQ: 0 });
    return def(nm, 'unknown', 'quantum-vulnerable', 'HIGH', R.pk + weak, { param: bits, classical: cl, nistQ: 0 });
  }

  // --- elliptic curves
  const cv = curveOf(c);
  if (c.startsWith('ecdh') || (hint === 'kex' && (cv || c === 'ec' || c === 'ecc')))
    return def(cv ? `ECDH ${cv.curve}` : 'ECDH', 'key-agree', 'quantum-vulnerable', 'CRITICAL', R.kex, { curve: cv?.curve, classical: cv?.bits, nistQ: 0 });
  if (c.startsWith('ecdsa') || (hint === 'sig' && (cv || c === 'ec')))
    return def(cv ? `ECDSA ${cv.curve}` : 'ECDSA', 'signature', 'quantum-vulnerable', 'HIGH', R.sig, { curve: cv?.curve, classical: cv?.bits, nistQ: 0 });
  if (c === 'ec' || c === 'ecc' || (cv && c.length <= 12))
    return def(cv ? `EC ${cv.curve}` : 'EC (elliptic curve)', 'unknown', 'quantum-vulnerable', 'HIGH', R.pk, { curve: cv?.curve, classical: cv?.bits, nistQ: 0 });
  if (c === 'dh' || c === 'dhe' || c === 'edh' || c.startsWith('diffiehellman') || c.startsWith('ffdhe') || c.startsWith('modp'))
    return def('DH (finite field)', 'key-agree', 'quantum-vulnerable', 'CRITICAL', R.kex, { nistQ: 0 });
  if (c === 'dsa') return def('DSA', 'signature', 'quantum-vulnerable', 'HIGH', `${R.sig} DSA is also withdrawn for signing (FIPS 186-5).`, { nistQ: 0 });
  if (c.startsWith('bls12381') || c === 'bls') return def('BLS12-381 signature', 'signature', 'quantum-vulnerable', 'HIGH', R.sig, { curve: 'BLS12-381', nistQ: 0 });

  // --- symmetric ciphers
  if (c.startsWith('aes') || c.startsWith('idaes')) {
    const bits = digits(/(128|192|256)/);
    const md = s.match(/(gcm-?siv|gcm|ccm|cbc|ctr|ecb|ofb|cfb\d*|kw|wrap|siv|ocb|xts)/)?.[1] ?? (hint === 'cipher-java' && c === 'aes' ? 'ecb' : undefined);
    const mode = md && ['gcm', 'ccm', 'cbc', 'ctr', 'ecb', 'ofb'].includes(md) ? md : md?.startsWith('cfb') ? 'cfb' : md ? 'other' : undefined;
    const ae = md && /gcm|ccm|siv|ocb/.test(md);
    const name = `AES${bits ? '-' + bits : ''}${md ? '-' + md.toUpperCase().replace('WRAP', 'KW') : ''}${hint === 'cipher-java' && c === 'aes' ? ' (Java default)' : ''}`;
    const nistQ = bits === '128' ? 1 : bits === '192' ? 3 : bits === '256' ? 5 : undefined;
    const extra = { param: bits, mode, classical: bits ? parseInt(bits, 10) : undefined, nistQ };
    if (md === 'ecb') return def(name, 'block-cipher', 'classically-weak', 'HIGH', R.ecb, extra);
    const [u, why]: [Urgency, string] = bits === '256' ? ['OK', R.sym256] : bits === '192' ? ['LOW', R.aes192] : bits === '128' ? ['MEDIUM', R.aes128] : ['MEDIUM', R.aesUnknown];
    return def(name, ae ? 'ae' : 'block-cipher', 'symmetric', u, why, extra);
  }
  if (c.includes('chacha20poly1305') || c === 'chacha20' || c.startsWith('chacha'))
    return def(c.startsWith('xchacha') ? 'XChaCha20-Poly1305' : c.includes('poly') ? 'ChaCha20-Poly1305' : 'ChaCha20', c.includes('poly') ? 'ae' : 'stream-cipher', 'symmetric', 'OK', R.sym256, { classical: 256 });
  if (c.includes('xsalsa20') || c.startsWith('salsa20'))
    return def(c.includes('poly') || c.startsWith('xsalsa') ? 'XSalsa20-Poly1305' : 'Salsa20', c.includes('poly') || c.startsWith('xsalsa') ? 'ae' : 'stream-cipher', 'symmetric', 'OK', R.sym256, { classical: 256 });
  if (/^(desede|3des|tripledes|des3|desede3|desede3cbc)/.test(c) || c.startsWith('descbc3') || c.startsWith('desede'))
    return def('3DES (TDEA)', 'block-cipher', 'classically-weak', 'HIGH', R.tdea, { classical: 112, nistQ: 0 });
  if (c.startsWith('des')) return def('DES', 'block-cipher', 'classically-weak', 'HIGH', R.des, { classical: 56, nistQ: 0 });
  if (/^(rc4|arc4|arcfour)/.test(c)) return def('RC4', 'stream-cipher', 'classically-weak', 'HIGH', R.rc4, { nistQ: 0 });
  if (c.startsWith('rc2')) return def('RC2', 'block-cipher', 'classically-weak', 'HIGH', R.rc4, { nistQ: 0 });
  if (/^(blowfish|bf(cbc|ecb|cfb|ofb)?$|cast5|cast128|idea)/.test(c))
    return def(c.startsWith('cast') ? 'CAST5' : c.startsWith('idea') ? 'IDEA' : 'Blowfish', 'block-cipher', 'classically-weak', 'MEDIUM', R.block64);
  if (c.startsWith('camellia')) {
    const bits = digits(/(128|192|256)/);
    return def(`Camellia${bits ? '-' + bits : ''}`, 'block-cipher', 'symmetric', bits === '256' ? 'OK' : 'MEDIUM', bits === '256' ? R.sym256 : R.aes128.replace('AES-128', 'Camellia-128'), { param: bits });
  }
  if (c.startsWith('sm4')) return def('SM4', 'block-cipher', 'symmetric', 'MEDIUM', R.aes128.replace('AES-128: NIST PQC category 1 and still approved in NIST IR 8547, but', 'SM4 (128-bit key):'));

  // --- MAC / KDF
  if (c.startsWith('hmac')) {
    const h = hashDef(c.slice(4).replace(/^with/, ''));
    if (!h) return def('HMAC', 'mac', 'symmetric', 'LOW', R.hmac256);
    const u: Urgency = h.urgency === 'OK' ? 'OK' : h.urgency === 'LOW' ? 'LOW' : 'MEDIUM';
    return def(`HMAC-${h.name}`, 'mac', 'symmetric', u, u === 'OK' ? R.sym256 : u === 'LOW' ? R.hmac256 : R.hmacWeak, { classical: h.classical });
  }
  if (c.startsWith('hkdf')) {
    const h = hashDef(c.slice(4));
    const u: Urgency = !h ? 'LOW' : h.urgency === 'OK' ? 'OK' : h.urgency === 'LOW' ? 'LOW' : 'MEDIUM';
    return def(h ? `HKDF-${h.name}` : 'HKDF', 'kdf', 'symmetric', u, u === 'OK' ? R.sym256 : R.kdfWeak);
  }
  if (c.startsWith('pbkdf2')) return def('PBKDF2', 'kdf', 'symmetric', 'LOW', R.kdfWeak);
  if (c.startsWith('scrypt')) return def('scrypt', 'kdf', 'symmetric', 'OK', R.kdfOk);
  if (c.startsWith('argon2')) return def('Argon2', 'kdf', 'symmetric', 'OK', R.kdfOk);
  if (c.startsWith('bcrypt')) return def('bcrypt', 'kdf', 'symmetric', 'LOW', R.kdfWeak);

  const h = hashDef(c);
  if (h) return h;
  if (hint === 'hash') return def(`hash (${raw.slice(0, 32)})`, 'hash', 'unknown', 'UNKNOWN', R.unknown);
  return null;
}

const UVPQ: AlgDef = def('UV-PQ hybrid (X-Wing / ML-DSA+Ed25519)', 'combiner', 'pq-hybrid', 'OK', R.uvpq, { nistQ: 3 });

// ---------------------------------------------------------------- hits and rules

type Ctx = 'hybrid' | 'fallback' | 'lockfile';
interface AlgHit { kind: 'alg'; def: AlgDef; ctx?: Ctx; symbol?: string }
interface LibHit { kind: 'lib'; eco: string; name: string; note?: string; symbol?: string }
interface ProtoHit { kind: 'proto'; name: string; ptype: 'tls' | 'ssh'; versions?: string[]; suites?: string[]; urgency: Urgency; why: string; perFile?: boolean; symbol?: string }
interface MatHit { kind: 'mat'; name: string; assetType: 'certificate' | 'related-crypto-material'; mtype: string; format: string; alg?: AlgDef; urgency: Urgency; why: string; symbol?: string }
type Hit = AlgHit | LibHit | ProtoHit | MatHit;

const A = (raw: string, hint: Hint = 'any'): Hit[] => {
  const d = classifyAlgorithm(raw, hint);
  return d ? [{ kind: 'alg', def: d }] : [];
};
const L = (eco: string, name: string, note?: string): Hit[] => [{ kind: 'lib', eco, name, note }];
const U = (): Hit[] => [{ kind: 'alg', def: UVPQ }];
const D = (d: AlgDef): Hit[] => [{ kind: 'alg', def: d }];

type Lang = 'js' | 'npmdeps' | 'rust' | 'cargo' | 'go' | 'gomod' | 'jvm' | 'jvmdeps' | 'dart' | 'pubspec' | 'python' | 'pydeps' | 'config' | 'pem';
interface Rule { langs: Lang[]; label: string; re: RegExp; gate?: RegExp; out: (m: RegExpExecArray) => Hit[]; symbol?: (m: RegExpExecArray) => string }

const CODE: Lang[] = ['js', 'rust', 'go', 'jvm', 'dart', 'python'];
const LEGACY_TLS = /^(sslv2|sslv3|ssl3|tlsv1(\.0)?|tlsv1\.1|tls1(\.0)?|tls1\.1|tls10|tls11|versiontls10|versiontls11|versionssl30|protocoltlsv1(_1)?|tlsv1_1|protocolsslv23|tls1_0|tls1_1|tlsversiontlsv1(_1)?|1\.0|1\.1)$/;

function versionHit(tokens: string[], perFile: boolean, isMin = false): Hit[] {
  const vs = tokens.map((t) => t.trim()).filter((t) => t && !t.startsWith('-') && !t.startsWith('!'));
  if (!vs.length) return [];
  const norm = vs.map((v) => v.toLowerCase().replace(/[\s"']/g, ''));
  const legacy = norm.some((v) => LEGACY_TLS.test(v.replace(/^ssl\./, '').replace(/^tls\./, '').replace(/^tlsversion\./, 'tlsversion')) || v === 'all');
  const has13 = norm.some((v) => /1\.?3|1_3|tls13/.test(v));
  const generic = norm.every((v) => /^(tls|ssl|default|tlsv1.?x)$/.test(v));
  const [urgency, why]: [Urgency, string] = generic
    ? ['UNKNOWN', 'Generic TLS protocol selection; the negotiated version depends on the runtime defaults.']
    : legacy
    ? ['HIGH', 'Legacy SSL/TLS versions (< TLS 1.2) enabled: classically weak. Hybrid PQ key exchange needs TLS 1.3 (US OMB M-26-15 / EO 14306: TLS 1.3 by 2030).']
    : has13 || isMin ? ['OK', isMin && !has13 ? 'Minimum TLS version 1.2 or later (TLS 1.3 still allowed). Key-exchange groups are assessed separately.' : 'TLS 1.3 available (required for hybrid PQ groups such as X25519MLKEM768). Key-exchange groups are assessed separately.']
      : ['MEDIUM', 'TLS 1.2 without TLS 1.3: hybrid PQ key exchange (X25519MLKEM768) is only defined for TLS 1.3.'];
  return [{ kind: 'proto', name: 'TLS', ptype: 'tls', versions: vs, urgency, why, perFile }];
}

function groupHits(list: string): Hit[] {
  const toks = list.split(/[:,\s]+/).map((t) => t.trim()).filter((t) => t && !/^(auto|default)$/i.test(t));
  const defs = toks.map((t) => classifyAlgorithm(t, 'kex')).filter((d): d is AlgDef => !!d);
  const pq = defs.some((d) => d.q === 'pq-hybrid' || d.q === 'post-quantum');
  const out: Hit[] = defs.map((d) => ({ kind: 'alg', def: d, ctx: pq && d.q === 'quantum-vulnerable' ? 'fallback' : undefined }));
  out.push({ kind: 'proto', name: 'TLS', ptype: 'tls', perFile: true,
    urgency: pq ? 'OK' : defs.length ? 'CRITICAL' : 'UNKNOWN',
    why: pq ? 'Hybrid PQ key-exchange group configured (classical groups remain as fallback for older clients).'
      : 'Only classical key-exchange groups configured: recorded sessions are exposed to harvest-now-decrypt-later. Add X25519MLKEM768 first in the group list.' });
  return out;
}

const TLS_KEYWORDS = /^(HIGH|MEDIUM|LOW|ALL|DEFAULT|COMPLEMENTOFDEFAULT|COMPLEMENTOFALL|ANULL|ENULL|EXPORT|EXP|NULL|SECLEVEL=\d|@STRENGTH|@SECLEVEL=\d|KRSA|ARSA|AECDH|ADH|SSLV3|TLSV1(\.2)?|PROFILE=SYSTEM|FIPS|SUITEB\d*)$/;
function suiteHits(list: string): Hit[] {
  const out: Hit[] = [];
  const suites: string[] = [];
  for (const raw of list.split(/[:,\s]+/)) {
    const t = raw.trim().replace(/^['"]|['"]$/g, '');
    if (!t || /^[!\-+@]/.test(t) || TLS_KEYWORDS.test(t.toUpperCase())) continue;
    suites.push(t);
    const tls13 = /^TLS_(AES|CHACHA20)/i.test(t);
    const u = t.toUpperCase().replace(/^TLS_/, '').replace(/_WITH_/, '-').replace(/_/g, '-');
    const p = u.split(/[-+]/);
    const has = (x: string) => p.includes(x);
    const kexE = has('ECDHE') || has('EECDH') || has('ECDH');
    const kexD = has('DHE') || has('EDH') || (has('DH') && !kexE);
    if (kexE) out.push(...A('ecdh', 'kex'));
    if (kexD) out.push(...A('dh', 'kex'));
    if (has('RSA') && (kexE || kexD)) out.push(...A('rsa', 'sig'));
    else if (has('RSA')) out.push(...A('rsa', 'kex'));
    // OpenSSL names without a key-exchange token (e.g. AES128-SHA, DES-CBC3-SHA) use RSA key transport.
    else if (!tls13 && !kexE && !kexD && !has('PSK') && !has('ECDSA') && /^(AES|DES|RC4|CAMELLIA|IDEA|SEED)/.test(p[0])) out.push(...A('rsa', 'kex'));
    if (has('ECDSA')) out.push(...A('ecdsa', 'sig'));
    const ai = p.findIndex((x) => x.startsWith('AES'));
    if (ai >= 0) {
      const bits = (p[ai].match(/(128|256)/) ?? p.slice(ai + 1).join('-').match(/^(128|256)/))?.[1];
      const mode = p.includes('GCM') || p[ai].includes('GCM') ? 'gcm' : p.includes('CCM') ? 'ccm' : p.includes('CBC') ? 'cbc' : u.endsWith('SHA') || /SHA(256|384)$/.test(u) ? 'cbc' : '';
      out.push(...A(`aes${bits ? '-' + bits : ''}${mode ? '-' + mode : ''}`, 'cipher'));
    }
    if (p.some((x) => x.startsWith('CHACHA20'))) out.push(...A('chacha20-poly1305'));
    if (u.includes('CBC3') || u.includes('3DES') || u.includes('DES-EDE3')) out.push(...A('3des'));
    else if (/(^|-)DES(-|$)/.test(u)) out.push(...A('des'));
    if (has('RC4')) out.push(...A('rc4'));
    const last = p[p.length - 1];
    if (last === 'SHA') out.push(...A('hmac-sha1'));
    if (last === 'MD5') out.push(...A('hmac-md5'));
  }
  if (suites.length) {
    let worstU: Urgency = 'OK';
    for (const h of out) if (h.kind === 'alg') worstU = worst(worstU, h.def.urgency);
    out.push({ kind: 'proto', name: 'TLS', ptype: 'tls', suites, perFile: true, urgency: worstU,
      why: 'Configured cipher suites; urgency is the worst algorithm they use. TLS 1.3 suites do not name the key exchange (see groups).' });
  }
  return out;
}

// Rust crates / Go packages → algorithms
const CRATES: Record<string, { algs?: [string, Hint][]; tls?: boolean; uvpq?: boolean }> = {
  ring: {}, 'aws-lc-rs': {}, openssl: {}, 'openssl-sys': {}, rustls: { tls: true }, 'tokio-rustls': { tls: true }, 'native-tls': { tls: true },
  rsa: { algs: [['rsa', 'any']] }, p256: { algs: [['p-256', 'curve']] }, p384: { algs: [['p-384', 'curve']] }, p521: { algs: [['p-521', 'curve']] },
  k256: { algs: [['secp256k1', 'curve']] }, secp256k1: { algs: [['secp256k1', 'curve']] },
  'ed25519-dalek': { algs: [['ed25519', 'any']] }, ed25519: { algs: [['ed25519', 'any']] }, 'x25519-dalek': { algs: [['x25519', 'any']] },
  'curve25519-dalek': {}, ecdsa: { algs: [['ecdsa', 'sig']] }, 'elliptic-curve': {}, dsa: { algs: [['dsa', 'any']] },
  'aes-gcm': { algs: [['aes-gcm', 'cipher']] }, 'aes-gcm-siv': { algs: [['aes-gcm-siv', 'cipher']] }, aes: { algs: [['aes', 'cipher']] },
  chacha20poly1305: { algs: [['chacha20-poly1305', 'any']] }, chacha20: { algs: [['chacha20', 'any']] },
  sha1: { algs: [['sha1', 'hash']] }, sha1_smol: { algs: [['sha1', 'hash']] }, sha2: { algs: [['sha256', 'hash']] }, sha3: { algs: [['sha3-256', 'hash']] },
  md5: { algs: [['md5', 'hash']] }, 'md-5': { algs: [['md5', 'hash']] }, md4: { algs: [['md4', 'hash']] }, des: { algs: [['des', 'any']] }, rc4: { algs: [['rc4', 'any']] },
  hmac: { algs: [['hmac', 'any']] }, hkdf: { algs: [['hkdf', 'any']] }, pbkdf2: { algs: [['pbkdf2', 'any']] }, argon2: { algs: [['argon2', 'any']] },
  scrypt: { algs: [['scrypt', 'any']] }, bcrypt: { algs: [['bcrypt', 'any']] }, blake2: { algs: [['blake2b', 'any']] }, blake3: { algs: [['blake3', 'any']] },
  'ml-kem': { algs: [['ml-kem', 'any']] }, 'ml-dsa': { algs: [['ml-dsa', 'any']] }, 'slh-dsa': { algs: [['slh-dsa', 'any']] },
  'pqcrypto-mlkem': { algs: [['ml-kem', 'any']] }, 'pqcrypto-kyber': { algs: [['ml-kem', 'any']] }, 'pqcrypto-mldsa': { algs: [['ml-dsa', 'any']] },
  'pqcrypto-dilithium': { algs: [['ml-dsa', 'any']] }, oqs: {}, 'x-wing': { algs: [['x-wing', 'any']] },
  jsonwebtoken: {}, 'alloy-signer': { algs: [['ecdsa-secp256k1', 'sig']] }, 'ethers-signers': { algs: [['ecdsa-secp256k1', 'sig']] },
  uvpq: { uvpq: true }, 'uv-pq': { uvpq: true }, 'uvpq-core': { uvpq: true },
};
function crateHits(name: string): Hit[] {
  const n = name.replace(/_/g, '-');
  const c = CRATES[n] ?? CRATES[name];
  if (!c) return [];
  const out: Hit[] = L('cargo', n);
  for (const [raw, hint] of c.algs ?? []) out.push(...A(raw, hint));
  if (c.tls) out.push({ kind: 'proto', name: 'TLS (library)', ptype: 'tls', urgency: 'UNKNOWN', why: 'TLS library in use; PQ readiness depends on version and configured key-exchange groups.' });
  if (c.uvpq) out.push(...U());
  return out;
}

const GO: Record<string, [string, Hint][] | 'tls' | 'ssh' | 'lib'> = {
  'crypto/md5': [['md5', 'hash']], 'crypto/sha1': [['sha1', 'hash']], 'crypto/sha256': [['sha256', 'hash']], 'crypto/sha512': [['sha512', 'hash']],
  'crypto/sha3': [['sha3-256', 'hash']], 'crypto/des': [['des', 'any']], 'crypto/rc4': [['rc4', 'any']], 'crypto/aes': [['aes', 'cipher']],
  'crypto/rsa': [['rsa', 'any']], 'crypto/ecdsa': [['ecdsa', 'sig']], 'crypto/ecdh': [['ecdh', 'kex']], 'crypto/ed25519': [['ed25519', 'any']],
  'crypto/elliptic': [['ec', 'any']], 'crypto/dsa': [['dsa', 'any']], 'crypto/hmac': [['hmac', 'any']], 'crypto/hkdf': [['hkdf', 'any']],
  'crypto/pbkdf2': [['pbkdf2', 'any']], 'crypto/mlkem': [['ml-kem', 'any']], 'crypto/rand': [['csprng', 'any']], 'crypto/tls': 'tls', 'crypto/x509': 'lib',
  'golang.org/x/crypto/chacha20poly1305': [['chacha20-poly1305', 'any']], 'golang.org/x/crypto/curve25519': [['x25519', 'any']],
  'golang.org/x/crypto/nacl/box': [['x25519', 'kex'], ['xsalsa20-poly1305', 'any']], 'golang.org/x/crypto/nacl/secretbox': [['xsalsa20-poly1305', 'any']],
  'golang.org/x/crypto/nacl/sign': [['ed25519', 'any']], 'golang.org/x/crypto/ed25519': [['ed25519', 'any']], 'golang.org/x/crypto/argon2': [['argon2', 'any']],
  'golang.org/x/crypto/scrypt': [['scrypt', 'any']], 'golang.org/x/crypto/bcrypt': [['bcrypt', 'any']], 'golang.org/x/crypto/blake2b': [['blake2b', 'any']],
  'golang.org/x/crypto/blake2s': [['blake2s', 'any']], 'golang.org/x/crypto/sha3': [['sha3-256', 'hash']], 'golang.org/x/crypto/hkdf': [['hkdf', 'any']],
  'golang.org/x/crypto/pbkdf2': [['pbkdf2', 'any']], 'golang.org/x/crypto/md4': [['md4', 'hash']], 'golang.org/x/crypto/ripemd160': [['ripemd160', 'hash']],
  'golang.org/x/crypto/ssh': 'ssh',
};
function goImportHits(path: string): Hit[] {
  const g = GO[path];
  const out: Hit[] = L('go', path);
  if (g === 'tls') out.push({ kind: 'proto', name: 'TLS (Go crypto/tls)', ptype: 'tls', urgency: 'UNKNOWN', why: 'Go crypto/tls: Go 1.24+ enables X25519MLKEM768 by default unless CurvePreferences overrides it. Check the Go version and tls.Config.' });
  else if (g === 'ssh') out.push({ kind: 'proto', name: 'SSH (x/crypto/ssh)', ptype: 'ssh', urgency: 'UNKNOWN', why: 'SSH library; PQ readiness depends on the configured key exchange (e.g. mlkem768x25519-sha256).' });
  else if (Array.isArray(g)) for (const [raw, hint] of g) out.push(...A(raw, hint));
  else if (!g) out.push(...A(path.split('/').pop() ?? '', 'any'));
  return out;
}

const PC: Record<string, [string, Hint]> = {
  RSAKeyGenerator: ['rsa', 'any'], RSAEngine: ['rsa', 'any'], OAEPEncoding: ['rsa-oaep', 'pke'], PKCS1Encoding: ['rsa', 'pke'], RSASigner: ['rsa', 'sig'],
  ECDSASigner: ['ecdsa', 'sig'], ECKeyGenerator: ['ec', 'any'], ECDHBasicAgreement: ['ecdh', 'kex'], AESEngine: ['aes', 'cipher'], AESFastEngine: ['aes', 'cipher'],
  GCMBlockCipher: ['aes-gcm', 'cipher'], ECBBlockCipher: ['aes-ecb', 'cipher'], DESedeEngine: ['desede', 'any'], DESEngine: ['des', 'any'],
  RC4Engine: ['rc4', 'any'], SHA1Digest: ['sha1', 'hash'], SHA224Digest: ['sha224', 'hash'], SHA256Digest: ['sha256', 'hash'], SHA384Digest: ['sha384', 'hash'],
  SHA512Digest: ['sha512', 'hash'], SHA3Digest: ['sha3-256', 'hash'], KeccakDigest: ['keccak256', 'hash'], MD5Digest: ['md5', 'hash'], MD4Digest: ['md4', 'hash'],
  RIPEMD160Digest: ['ripemd160', 'hash'], Blake2bDigest: ['blake2b', 'hash'], HMac: ['hmac', 'any'], PBKDF2KeyDerivator: ['pbkdf2', 'any'], Scrypt: ['scrypt', 'any'],
  Argon2BytesGenerator: ['argon2', 'any'], ChaCha20Poly1305: ['chacha20-poly1305', 'any'],
};

// Dotted OIDs (NIST CSOR, RFC 8410, RFC 5480, SEC 2) mapped to an algorithm string and hint.
const SLH = ['sha2-128s', 'sha2-128f', 'sha2-192s', 'sha2-192f', 'sha2-256s', 'sha2-256f', 'shake-128s', 'shake-128f', 'shake-192s', 'shake-192f', 'shake-256s', 'shake-256f'];
const OIDS: Record<string, [string, Hint]> = {
  '1.3.101.110': ['x25519', 'any'], '1.3.101.111': ['x448', 'any'], '1.3.101.112': ['ed25519', 'any'], '1.3.101.113': ['ed448', 'any'],
  '2.16.840.1.101.3.4.4.1': ['ml-kem-512', 'any'], '2.16.840.1.101.3.4.4.2': ['ml-kem-768', 'any'], '2.16.840.1.101.3.4.4.3': ['ml-kem-1024', 'any'],
  '2.16.840.1.101.3.4.3.17': ['ml-dsa-44', 'any'], '2.16.840.1.101.3.4.3.18': ['ml-dsa-65', 'any'], '2.16.840.1.101.3.4.3.19': ['ml-dsa-87', 'any'],
  ...Object.fromEntries(SLH.map((p, i) => [`2.16.840.1.101.3.4.3.${20 + i}`, [`slh-dsa-${p}`, 'any'] as [string, Hint]])),
  '1.2.840.113549.1.1.1': ['rsa', 'any'], '1.2.840.10045.2.1': ['ec', 'any'], '1.2.840.10045.3.1.7': ['p-256', 'curve'],
  '1.3.132.0.34': ['p-384', 'curve'], '1.3.132.0.35': ['p-521', 'curve'], '1.3.132.0.10': ['secp256k1', 'curve'],
};

const JOSE_LIT = /['"`](HS256|HS384|HS512|RS256|RS384|RS512|PS256|PS384|PS512|ES256K|ES256|ES384|ES512|EdDSA|RSA-OAEP-256|RSA-OAEP|RSA1_5|ECDH-ES(?:\+A\d+KW)?|A128GCM|A192GCM|A256GCM|A128KW|A256KW|ML-DSA-(?:44|65|87))['"`]/g;
const Q = `['"\`]`;

export const RULES: Rule[] = [
  // ---- JS / TS: node:crypto
  { langs: ['js'], label: 'node:crypto createHash', re: new RegExp(`\\bcreateHash\\(\\s*${Q}([\\w./-]+)${Q}`, 'g'), out: (m) => A(m[1], 'hash') },
  { langs: ['js'], label: 'node:crypto createHmac', re: new RegExp(`\\bcreateHmac\\(\\s*${Q}([\\w./-]+)${Q}`, 'g'), out: (m) => A('hmac-' + m[1]) },
  { langs: ['js'], label: 'node:crypto cipher', re: new RegExp(`\\bcreate(?:De)?[cC]ipheriv?\\(\\s*${Q}([\\w./-]+)${Q}`, 'g'), out: (m) => A(m[1], 'cipher') },
  { langs: ['js'], label: 'node:crypto key generation', re: new RegExp(`\\bgenerateKey(?:Pair)?(?:Sync)?\\(\\s*${Q}([\\w./-]+)${Q}`, 'g'), out: (m) => A(m[1], 'keygen') },
  { langs: ['js'], label: 'namedCurve', re: new RegExp(`\\bnamedCurve\\s*:\\s*${Q}([\\w./-]+)${Q}`, 'g'), out: (m) => A(m[1], 'curve') },
  { langs: ['js'], label: 'node:crypto createECDH', re: new RegExp(`\\bcreateECDH\\(\\s*${Q}([\\w./-]+)${Q}`, 'g'), out: (m) => A('ecdh-' + m[1]) },
  { langs: ['js'], label: 'node:crypto Diffie-Hellman', re: /\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\(/g, out: () => A('dh') },
  { langs: ['js'], label: 'node:crypto sign/verify', re: new RegExp(`\\bcreate(?:Sign|Verify)\\(\\s*${Q}([\\w./-]+)${Q}`, 'g'),
    out: (m) => { const d = classifyAlgorithm(m[1], 'sig'); return d && d.primitive === 'hash' ? D(def(`RSA/ECDSA signature with ${d.name}`, 'signature', 'quantum-vulnerable', 'HIGH', R.sig, { nistQ: 0 })) : d ? D(d) : []; } },
  { langs: ['js'], label: 'node:crypto hkdf', re: new RegExp(`\\bhkdf(?:Sync)?\\(\\s*${Q}([\\w-]+)${Q}`, 'g'), out: (m) => A('hkdf-' + m[1]) },
  { langs: ['js'], label: 'node:crypto pbkdf2/scrypt', re: /\b(pbkdf2|scrypt)(?:Sync)?\(/g, out: (m) => A(m[1]) },
  { langs: ['js'], label: 'CSPRNG', re: /\b(?:randomBytes|randomFillSync|getRandomValues|randomUUID|randomInt)\(/g, out: () => A('csprng') },
  // ---- JS / TS: WebCrypto
  { langs: ['js'], label: 'WebCrypto algorithm', gate: /subtle|webcrypto|importKey|generateKey|deriveBits/,
    re: new RegExp(`\\bname\\s*:\\s*${Q}(AES-GCM|AES-CBC|AES-CTR|AES-KW|RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|HMAC|HKDF|PBKDF2|Ed25519|X25519|Ed448|X448)${Q}`, 'g'),
    out: (m) => A(m[1], m[1] === 'RSASSA-PKCS1-v1_5' ? 'sig' : 'any') },
  { langs: ['js'], label: 'WebCrypto digest', re: new RegExp(`\\bsubtle\\.digest\\(\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}([\\w-]+)${Q}`, 'g'), out: (m) => A(m[1], 'hash') },
  { langs: ['js'], label: 'WebCrypto hash parameter', gate: /subtle|webcrypto|importKey/, re: new RegExp(`\\bhash\\s*:\\s*(?:\\{\\s*name\\s*:\\s*)?${Q}(SHA-(?:1|256|384|512))${Q}`, 'g'), out: (m) => A(m[1], 'hash') },
  // ---- JS / TS: JOSE / JWT
  { langs: ['js', 'python'], label: 'JOSE/JWT algorithm', gate: /\bjose\b|jsonwebtoken|\bjwt\b|JWT|JWS|JWE/, re: JOSE_LIT, out: (m) => A(m[1], 'jose') },
  // ---- JS / TS: tweetnacl, noble, ethers
  { langs: ['js'], label: 'tweetnacl', gate: /tweetnacl|\bnacl\b/, re: /\bnacl\.(box|secretbox|sign|scalarMult|hash)\b/g,
    out: (m) => ({ box: [...A('x25519'), ...A('xsalsa20-poly1305')], secretbox: A('xsalsa20-poly1305'), sign: A('ed25519'), scalarMult: A('x25519'), hash: A('sha512') } as Record<string, Hit[]>)[m[1]] ?? [] },
  { langs: ['js'], label: '@noble import', re: /['"`]@noble\/(curves|hashes|ciphers|post-quantum|ed25519|secp256k1)(?:\/([\w.-]+))?['"`]/g,
    out: (m) => {
      const sub = (m[2] ?? m[1]).replace(/\.js$/, '');
      const map: Record<string, Hit[]> = {
        ed25519: A('ed25519'), secp256k1: A('ecdsa-secp256k1', 'sig'), p256: A('p-256', 'curve'), nist: A('p-256', 'curve'), p384: A('p-384', 'curve'), p521: A('p-521', 'curve'),
        ed448: A('ed448'), 'bls12-381': A('bls12-381'), sha256: A('sha256'), sha2: A('sha256'), sha512: A('sha512'), sha1: A('sha1'), legacy: A('sha1'), sha3: A('sha3-256'),
        blake2b: A('blake2b'), blake2: A('blake2b'), blake3: A('blake3'), hmac: A('hmac'), hkdf: A('hkdf'), pbkdf2: A('pbkdf2'), scrypt: A('scrypt'), argon2: A('argon2'),
        aes: A('aes', 'cipher'), chacha: A('chacha20-poly1305'), salsa: A('xsalsa20-poly1305'), 'ml-kem': A('ml-kem'), 'ml-dsa': A('ml-dsa'), 'slh-dsa': A('slh-dsa'), hybrid: A('x-wing'),
      };
      return [...L('npm', `@noble/${m[1]}`), ...(map[sub] ?? [])];
    } },
  { langs: ['js'], label: 'ethers / secp256k1 signing', gate: /\bethers\b|secp256k1|web3|viem/,
    re: /\b(Wallet\.createRandom|Wallet\.fromPhrase|HDNodeWallet|SigningKey|signMessage|signTypedData|signTransaction|verifyMessage|recoverAddress|privateKeyToAccount)\b/g, out: () => A('ecdsa-secp256k1', 'sig') },
  { langs: ['js'], label: 'Keccak-256', gate: /\bethers\b|web3|viem|keccak/, re: /\b(?:keccak256|solidityPackedKeccak256)\(/g, out: () => A('keccak256') },
  { langs: ['js'], label: 'crypto-js', gate: /crypto-js|CryptoJS/, re: /\bCryptoJS\.(MD5|SHA1|SHA256|SHA512|SHA3|AES|DES|TripleDES|RC4|HmacSHA1|HmacSHA256|HmacSHA512|PBKDF2)\b/g, out: (m) => A(m[1], m[1] === 'AES' ? 'cipher' : 'any') },
  { langs: ['js'], label: 'JS crypto library import', re: /(?:\bfrom\s+|\brequire\(\s*|\bimport\(\s*|\bimport\s+)['"`](jose|jsonwebtoken|tweetnacl|tweetnacl-util|ethers|web3|viem|node-forge|crypto-js|elliptic|secp256k1|bcrypt|bcryptjs|argon2|libsodium-wrappers|openpgp|uvpq|@united-valuta\/uvpq|node:crypto|crypto)(?:\/[\w./-]*)?['"`]/g,
    out: (m) => [...L('npm', m[1]), ...(m[1].endsWith('uvpq') ? U() : [])] },
  { langs: ['npmdeps'], label: 'package.json dependency', re: /"(jose|jsonwebtoken|tweetnacl|ethers|web3|viem|node-forge|crypto-js|elliptic|secp256k1|bcrypt|bcryptjs|argon2|libsodium-wrappers|openpgp|uvpq|@noble\/[\w-]+)"\s*:\s*"/g,
    out: (m) => [...L('npm', m[1]), ...(m[1] === 'uvpq' ? U() : [])] },

  // ---- Rust
  { langs: ['cargo'], label: 'Cargo dependency', re: /^\s*(?:\[(?:[\w.-]*dependencies)\.)?([A-Za-z0-9_-]+)\]?\s*=/g, out: (m) => crateHits(m[1]) },
  { langs: ['cargo'], label: 'Cargo.lock package', re: /^name\s*=\s*"([A-Za-z0-9_-]+)"/g, out: (m) => crateHits(m[1]) },
  { langs: ['rust'], label: 'Rust use', re: /^\s*(?:pub(?:\([\w ]+\))?\s+)?(?:use|extern\s+crate)\s+([a-z0-9_]+)/g, out: (m) => crateHits(m[1]) },
  { langs: ['rust'], label: 'ring algorithm', gate: /\bring::|use ring\b|aws_lc_rs/,
    re: /\b(ECDSA_P256_SHA256_\w+|ECDSA_P384_SHA384_\w+|ED25519|X25519|ECDH_P256|ECDH_P384|AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|SHA1_FOR_LEGACY_USE_ONLY|SHA256|SHA384|SHA512|RSA_PKCS1_\w+|RSA_PSS_\w+|HMAC_SHA256|HMAC_SHA384|HMAC_SHA512|X25519MLKEM768)\b/g,
    out: (m) => A(m[1].replace(/_FOR_LEGACY_USE_ONLY/, '').replace(/_/g, '-'), m[1].startsWith('RSA_PKCS1') ? 'sig' : 'any') },
  { langs: ['rust'], label: 'openssl crate', gate: /\bopenssl::|use openssl\b/,
    re: /\b(?:Cipher::(\w+)\(\)|MessageDigest::(\w+)\(\)|Nid::(X9_62_PRIME256V1|SECP384R1|SECP521R1|SECP256K1)|PKey::generate_(ed25519|x25519|ed448|x448)|(Rsa::generate))/g,
    out: (m) => m[1] ? A(m[1].replace(/_/g, '-'), 'cipher') : m[2] ? A(m[2], 'hash') : m[3] ? A(m[3].replace('X9_62_', ''), 'curve') : m[4] ? A(m[4]) : A('rsa') },
  // ---- Go
  { langs: ['go'], label: 'Go import', re: /"((?:crypto\/[\w/]+)|(?:golang\.org\/x\/crypto\/[\w/]+)|(?:github\.com\/cloudflare\/circl\/[\w/]+)|(?:filippo\.io\/[\w./-]+))"/g, out: (m) => goImportHits(m[1]) },
  { langs: ['go'], label: 'Go curve', re: /\b(elliptic|ecdh)\.(P256|P384|P521|X25519)\(\)/g, out: (m) => A(m[2], m[1] === 'ecdh' ? 'kex' : 'curve') },
  { langs: ['go'], label: 'Go tls group', re: /\btls\.(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519|CurveP256|CurveP384|CurveP521)\b/g, out: (m) => A(m[1], 'kex') },
  { langs: ['go'], label: 'Go tls version', re: /\btls\.(VersionSSL30|VersionTLS10|VersionTLS11|VersionTLS12|VersionTLS13)\b/g, out: (m) => versionHit([m[1]], false, true) },
  { langs: ['go'], label: 'Go mlkem', re: /\bmlkem\.GenerateKey(768|1024)\b/g, out: (m) => A('ml-kem-' + m[1]) },
  { langs: ['gomod'], label: 'go.mod', re: /^\s*(?:require\s+)?(golang\.org\/x\/crypto|github\.com\/cloudflare\/circl|filippo\.io\/[\w.-]+)\s/g, out: (m) => L('go', m[1]) },
  // ---- Java / Kotlin
  { langs: ['jvm'], label: 'JCA getInstance', re: /\b(KeyPairGenerator|Cipher|Signature|MessageDigest|Mac|KeyAgreement|KeyGenerator|SecretKeyFactory|KeyFactory|KEM|SSLContext)\.getInstance\(\s*"([^"]{1,80})"/g,
    out: (m) => {
      const cls = m[1], a = m[2];
      if (cls === 'SSLContext') return versionHit([a], false);
      const hint: Hint = cls === 'Cipher' ? 'cipher-java' : cls === 'Signature' ? 'sig' : cls === 'MessageDigest' ? 'hash' : cls === 'KeyAgreement' ? 'kex' : 'keygen';
      return A(a, hint);
    } },
  { langs: ['jvm'], label: 'ECGenParameterSpec', re: /\bnew\s+ECGenParameterSpec\(\s*"([^"]{1,40})"/g, out: (m) => A(m[1], 'curve') },
  { langs: ['jvm'], label: 'BouncyCastle', re: /\b(?:import\s+(org\.bouncycastle\.[\w.]+)|(BouncyCastle(?:PQC|Fips)?Provider))\b/g,
    out: (m) => L('maven', m[1]?.includes('.pqc.') || m[2]?.includes('PQC') ? 'BouncyCastle (PQC)' : 'BouncyCastle') },
  { langs: ['jvm'], label: 'UV-PQ JVM', re: /\bimport\s+(?:static\s+)?com\.unitedvaluta\.pq\b/g, out: () => [...L('maven', 'uvpq (com.unitedvaluta.pq)'), ...U()] },
  { langs: ['jvmdeps'], label: 'JVM dependency', re: /\b(org\.bouncycastle|bcprov|bcpkix|bcpqc|com\.google\.crypto\.tink|org\.conscrypt|io\.jsonwebtoken|com\.nimbusds|org\.web3j)\b/g, out: (m) => L('maven', m[1]) },
  // ---- Dart / Flutter
  { langs: ['dart'], label: 'Dart import', re: /\bimport\s+['"]package:(pointycastle|cryptography|cryptography_flutter|flutter_secure_storage|crypto|web3dart|ed25519_edwards|encrypt|fast_rsa|uvpq|uv_pq)\//g,
    out: (m) => [...L('pub', m[1], m[1] === 'flutter_secure_storage' ? 'Platform keystore/keychain-backed secret storage (Android Keystore / iOS Keychain).' : undefined), ...(m[1].startsWith('uv') ? U() : [])] },
  { langs: ['dart'], label: 'pointycastle', gate: /pointycastle/, re: new RegExp(`\\b(${Object.keys(PC).join('|')}|ECCurve_\\w+)\\b`, 'g'),
    out: (m) => m[1].startsWith('ECCurve_') ? A(m[1].slice(8), 'curve') : A(PC[m[1]][0], PC[m[1]][1]) },
  { langs: ['dart'], label: 'package:cryptography', gate: /package:cryptography/,
    re: /\b(Aes(?:Gcm|Cbc|Ctr)\.with(?:128|192|256)bits|X?[Cc]hacha20\.poly1305Aead|Ed25519|X25519|Ecdsa\.p(?:256|384|521)|Ecdh\.p(?:256|384|521)|RsaPss|RsaSsaPkcs1v15|Sha1|Sha224|Sha256|Sha384|Sha512|Blake2b|Blake2s|Hmac\.sha(?:1|224|256|384|512)|Pbkdf2|Argon2id|Hkdf)\b/g,
    out: (m) => {
      const s = m[1];
      const aes = s.match(/^Aes(Gcm|Cbc|Ctr)\.with(\d+)bits$/);
      if (aes) return A(`aes-${aes[2]}-${aes[1].toLowerCase()}`, 'cipher');
      if (s === 'RsaSsaPkcs1v15') return A('rsassa-pkcs1', 'sig');
      return A(s.replace('.', '-').replace(/^Xc/, 'xc').replace(/Aead$/, ''), s.startsWith('Ecdh') ? 'kex' : 'any');
    } },
  { langs: ['dart'], label: 'package:crypto', gate: /package:crypto\//, re: /\b(md5|sha1|sha224|sha256|sha384|sha512)\.convert\(|\bHmac\(\s*(md5|sha1|sha256|sha384|sha512)\b/g,
    out: (m) => m[1] ? A(m[1], 'hash') : A('hmac-' + m[2]) },
  { langs: ['pubspec'], label: 'pubspec dependency', re: /^\s+(pointycastle|cryptography|cryptography_flutter|flutter_secure_storage|crypto|web3dart|encrypt|fast_rsa|uvpq):/g, out: (m) => [...L('pub', m[1]), ...(m[1] === 'uvpq' ? U() : [])] },
  // ---- Python
  { langs: ['python'], label: 'hashlib', re: /\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_224|sha3_256|sha3_384|sha3_512|blake2b|blake2s|shake_128|shake_256|pbkdf2_hmac|scrypt)\(/g, out: (m) => A(m[1], 'hash') },
  { langs: ['python'], label: 'hashlib.new', re: /\bhashlib\.new\(\s*['"]([\w-]+)['"]/g, out: (m) => A(m[1], 'hash') },
  { langs: ['python'], label: 'hmac', re: /\bhmac\.(?:new|digest)\([^)\n]{0,200}?\b(?:hashlib\.)?(md5|sha1|sha256|sha384|sha512)\b/g, out: (m) => A('hmac-' + m[1]), symbol: (m) => `hmac(..., ${m[1]})` },
  { langs: ['python'], label: 'cryptography keygen', gate: /cryptography/, re: /\b(rsa|ec|ed25519|ed448|x25519|x448|dh|dsa)\.generate_private_key\(|\b(Ed25519|X25519|Ed448|X448)PrivateKey\.generate\(/g,
    out: (m) => A(m[1] ?? m[2], m[1] === 'dh' ? 'kex' : 'any') },
  { langs: ['python'], label: 'cryptography curve', gate: /cryptography/, re: /\bec\.(SECP256R1|SECP384R1|SECP521R1|SECP256K1|BrainpoolP\w+)\b/g, out: (m) => A(m[1], 'curve') },
  { langs: ['python'], label: 'cryptography ECDH/ECDSA', gate: /cryptography/, re: /\bec\.(ECDH|ECDSA)\(/g, out: (m) => A(m[1], m[1] === 'ECDH' ? 'kex' : 'sig') },
  { langs: ['python'], label: 'cryptography cipher', gate: /cryptography/, re: /\balgorithms\.(AES|AES128|AES256|TripleDES|ARC4|Blowfish|ChaCha20|Camellia|CAST5|IDEA)\b|\bmodes\.(ECB)\b/g,
    out: (m) => m[2] ? A('aes-ecb', 'cipher') : A(m[1], 'cipher') },
  { langs: ['python'], label: 'cryptography AEAD', gate: /cryptography/, re: /\b(AESGCM|AESCCM|AESOCB3|AESSIV|ChaCha20Poly1305|Fernet|MultiFernet)\b/g,
    out: (m) => m[1].includes('Fernet') ? [...A('aes-128-cbc'), ...A('hmac-sha256')] : A(m[1].replace(/^AES/, 'aes-'), 'cipher') },
  { langs: ['python'], label: 'cryptography hash', gate: /cryptography/, re: /\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA512_256|SHA3_256|SHA3_384|SHA3_512|BLAKE2b|BLAKE2s)\b/g, out: (m) => A(m[1], 'hash') },
  { langs: ['python'], label: 'cryptography padding', gate: /cryptography/, re: /\bpadding\.(OAEP|PSS|PKCS1v15)\b/g, out: (m) => A(m[1] === 'OAEP' ? 'rsa-oaep' : m[1] === 'PSS' ? 'rsa-pss' : 'rsa') },
  { langs: ['python'], label: 'cryptography KDF', gate: /cryptography/, re: /\b(PBKDF2HMAC|Scrypt|HKDF|Argon2id)\b/g, out: (m) => A(m[1]) },
  { langs: ['python'], label: 'PyNaCl', gate: /\bnacl\b/, re: /\b(nacl\.public|SealedBox|nacl\.signing|nacl\.secret|SecretBox)\b/g,
    out: (m) => m[1] === 'nacl.signing' ? A('ed25519') : m[1].includes('ecret') ? A('xsalsa20-poly1305') : [...A('x25519'), ...A('xsalsa20-poly1305')] },
  { langs: ['python'], label: 'Python crypto import', re: /^\s*(?:from|import)\s+(cryptography|nacl|Crypto|Cryptodome|ecdsa|rsa|jwt|jose|ssl|uvpq)\b/g,
    out: (m) => [...L('pypi', m[1]), ...(m[1] === 'uvpq' ? U() : [])] },
  { langs: ['python'], label: 'Python ssl', re: /\bssl\.(PROTOCOL_SSLv23|PROTOCOL_TLSv1_1|PROTOCOL_TLSv1_2|PROTOCOL_TLSv1|TLSVersion\.TLSv1_3|TLSVersion\.TLSv1_2|TLSVersion\.TLSv1_1|TLSVersion\.TLSv1)\b/g,
    out: (m) => versionHit([m[1].replace('PROTOCOL_', '').replace('TLSVersion.', '').replace('SSLv23', 'SSLv3').replace(/_/g, '.')], false, m[1].startsWith('TLSVersion')) },
  { langs: ['pydeps'], label: 'Python dependency', re: /^\s*['"]?(cryptography|pynacl|pycryptodome|pycryptodomex|ecdsa|rsa|pyjwt|python-jose|pyopenssl|uvpq)\b/gi, out: (m) => L('pypi', m[1].toLowerCase()) },
  // ---- TLS configuration (nginx, Apache, OpenSSL, HAProxy, generic)
  { langs: ['config'], label: 'nginx ssl_protocols', re: /^\s*ssl_protocols\s+([^;]+);/g, out: (m) => versionHit(m[1].split(/\s+/), true) },
  { langs: ['config'], label: 'nginx ssl_ciphers', re: /^\s*ssl_ciphers\s+['"]?([^;'"]+)['"]?\s*;/g, out: (m) => suiteHits(m[1]) },
  { langs: ['config'], label: 'nginx ssl_ecdh_curve', re: /^\s*ssl_ecdh_curve\s+([^;]+);/g, out: (m) => groupHits(m[1]) },
  { langs: ['config'], label: 'Apache SSLProtocol', re: /^\s*SSLProtocol\s+(.+)$/gi, out: (m) => versionHit(m[1].split(/\s+/).map((t) => t.replace(/^\+/, '')), true) },
  { langs: ['config'], label: 'Apache SSLCipherSuite', re: /^\s*SSLCipherSuite\s+(?:TLSv1\.3\s+)?['"]?([^'"\s]+)/gi, out: (m) => suiteHits(m[1]) },
  { langs: ['config'], label: 'Apache/OpenSSL groups', re: /^\s*(?:SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+|(?:Groups|Curves)\s*=\s*)(\S+)/gi, out: (m) => groupHits(m[1]) },
  { langs: ['config'], label: 'OpenSSL CipherString', re: /^\s*CipherString\s*=\s*(\S+)/gi, out: (m) => suiteHits(m[1]) },
  { langs: ['config'], label: 'OpenSSL MinProtocol', re: /^\s*MinProtocol\s*=\s*(\S+)/gi, out: (m) => versionHit([m[1]], true, true) },
  { langs: ['config'], label: 'HAProxy', re: /\b(ssl-default-(?:bind|server)-ciphers|ssl-min-ver|curves)\s+(\S+)/g,
    out: (m) => m[1] === 'ssl-min-ver' ? versionHit([m[2]], true, true) : m[1] === 'curves' ? groupHits(m[2]) : suiteHits(m[2]) },
  { langs: ['config'], label: 'TLS minimum version setting', re: /\b(?:min_?tls_?version|tls_?min_?version|minVersion|ssl_min_protocol_version|minimum_protocol_version|min_protocol_version)\b\s*[:=]\s*['"]?([\w.]+)/gi,
    out: (m) => versionHit([m[1]], true, true) },
  // ---- well-known algorithm OIDs and PQ identifiers anywhere in code
  { langs: CODE, label: 'algorithm OID', re: /['"`]((?:1\.3\.101\.11[0-3])|(?:2\.16\.840\.1\.101\.3\.4\.[34]\.\d{1,2})|(?:1\.2\.840\.113549\.1\.1\.1)|(?:1\.2\.840\.10045\.(?:2\.1|3\.1\.7))|(?:1\.3\.132\.0\.(?:10|34|35)))['"`]/g,
    out: (m) => { const n = OIDS[m[1]]; return n ? A(n[0], n[1]) : []; } },
  { langs: CODE, label: 'PQ identifier', re: /\b(?:ML_?KEM_?|MLKEM)(512|768|1024)(?![0-9])|\b(?:ML_?DSA_?|MLDSA)(44|65|87)(?![0-9])/g,
    out: (m) => A(m[1] ? 'ml-kem-' + m[1] : 'ml-dsa-' + m[2]) },
  // ---- hybrid TLS group constants anywhere in code
  { langs: CODE, label: 'PQ hybrid TLS group', re: /\b(X25519MLKEM768|X25519Kyber768Draft00|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b/g, out: (m) => A(m[1], 'kex') },
];

// ---------------------------------------------------------------- PEM headers (header type only)

const PEM_RE = /-----BEGIN ([A-Z0-9 ]{1,40})-----/g;
function pemHit(type: string): Hit {
  const t = type.trim();
  const mat = (name: string, mtype: string, assetType: MatHit['assetType'], urgency: Urgency, why: string, alg?: AlgDef): Hit =>
    ({ kind: 'mat', name, mtype, assetType, format: 'PEM', urgency, why, alg, symbol: `-----BEGIN ${t}-----` });
  const privNote = ' Private key material is stored in the scanned tree (contents not read): confirm it is a test fixture or move it to a secret store.';
  switch (t) {
    case 'CERTIFICATE': case 'TRUSTED CERTIFICATE': case 'X509 CERTIFICATE':
      return mat('X.509 certificate', 'certificate', 'certificate', 'HIGH', 'Certificate signature and key are assumed classical (RSA/ECDSA); post-quantum WebPKI certificates are not yet deployable. Contents not parsed by design. ' + IR8547 + '.');
    case 'RSA PRIVATE KEY': return mat('RSA private key', 'private-key', 'related-crypto-material', 'HIGH', R.pk + privNote, classifyAlgorithm('rsa')!);
    case 'RSA PUBLIC KEY': return mat('RSA public key', 'public-key', 'related-crypto-material', 'HIGH', R.pk, classifyAlgorithm('rsa')!);
    case 'EC PRIVATE KEY': return mat('EC private key', 'private-key', 'related-crypto-material', 'HIGH', R.pk + privNote, classifyAlgorithm('ec')!);
    case 'DSA PRIVATE KEY': return mat('DSA private key', 'private-key', 'related-crypto-material', 'HIGH', R.sig + privNote, classifyAlgorithm('dsa')!);
    case 'EC PARAMETERS': return mat('EC parameters', 'other', 'related-crypto-material', 'HIGH', R.pk, classifyAlgorithm('ec')!);
    case 'DH PARAMETERS': return mat('DH parameters', 'other', 'related-crypto-material', 'CRITICAL', R.kex, classifyAlgorithm('dh')!);
    case 'PRIVATE KEY': case 'ENCRYPTED PRIVATE KEY': case 'OPENSSH PRIVATE KEY':
      return mat(`${t === 'OPENSSH PRIVATE KEY' ? 'OpenSSH' : t === 'ENCRYPTED PRIVATE KEY' ? 'Encrypted PKCS#8' : 'PKCS#8'} private key`, 'private-key', 'related-crypto-material', 'UNKNOWN',
        'Key algorithm is not visible in the PEM header and the body is never read by design. Inspect manually.' + privNote);
    case 'PUBLIC KEY': return mat('Public key (SPKI)', 'public-key', 'related-crypto-material', 'UNKNOWN', 'Key algorithm is not visible in the PEM header; the body is not read by design.');
    case 'CERTIFICATE REQUEST': case 'NEW CERTIFICATE REQUEST':
      return mat('PKCS#10 certificate request', 'other', 'related-crypto-material', 'HIGH', 'Certificate request; key assumed classical (contents not parsed). ' + IR8547 + '.');
    default:
      return mat(`PEM ${t}`, /PRIVATE/.test(t) ? 'private-key' : /PUBLIC/.test(t) ? 'public-key' : 'other', 'related-crypto-material', 'UNKNOWN', 'PEM object; type recorded from the header only.');
  }
}

// ---------------------------------------------------------------- file walking

const MAX_FILE = 2 * 1024 * 1024;
const MAX_LINE = 4000;
const SKIP_DIRS = new Set(['node_modules', 'target', 'build', '.git', 'dist', '.dart_tool', '.gradle', '__pycache__', 'unitedvaluta-keys']);
const NEVER_OPEN = (n: string) => /^\.env/i.test(n) || /^key\.properties$/i.test(n);
const IGNORE_MARKER = /uvpq-cbom: ignore-file/;
const KEYSTORE = /\.(jks|keystore|p12|pfx|bks|jceks)$/i;
const EXT: Record<string, Lang> = {
  '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'js', '.ts': 'js', '.mts': 'js', '.cts': 'js', '.tsx': 'js',
  '.rs': 'rust', '.go': 'go', '.java': 'jvm', '.kt': 'jvm', '.kts': 'jvm', '.dart': 'dart', '.py': 'python',
  '.conf': 'config', '.cnf': 'config', '.cfg': 'config', '.ini': 'config', '.yaml': 'config', '.yml': 'config', '.toml': 'config', '.properties': 'config',
  '.pem': 'pem', '.crt': 'pem', '.cer': 'pem', '.key': 'pem', '.csr': 'pem', '.pub': 'pem', '.ca-bundle': 'pem',
};
function langOf(name: string): Lang | null {
  const n = name.toLowerCase();
  if (n === 'package.json') return 'npmdeps';
  if (n === 'cargo.toml' || n === 'cargo.lock') return 'cargo';
  if (n === 'go.mod') return 'gomod';
  if (n === 'build.gradle' || n === 'build.gradle.kts' || n === 'pom.xml' || n === 'libs.versions.toml') return 'jvmdeps';
  if (n === 'pubspec.yaml' || n === 'pubspec.lock') return 'pubspec';
  if (/^requirements.*\.txt$/.test(n) || n === 'pyproject.toml' || n === 'pipfile' || n === 'setup.cfg') return 'pydeps';
  if (n === 'caddyfile' || n === '.htaccess' || n === 'nginx.conf') return 'config';
  return EXT[extname(n)] ?? null;
}

interface Occ { location: string; line?: number; symbol?: string; additionalContext?: string }
interface Agg { key: string; hit: Hit; urgency: Urgency; why: Set<string>; occ: Occ[]; count: number; location?: string; versions: Set<string>; suites: Set<string> }

export interface ScanStats { filesIgnoredByMarker: number; filesScanned: number; filesSkippedLarge: number; filesNeverOpened: number; keystoresListed: number; dirsSkipped: number }

class Collector {
  aggs = new Map<string, Agg>();
  add(h: Hit, occ: Occ, file: string) {
    let key: string;
    let urgency: Urgency;
    let why: string;
    if (h.kind === 'alg') {
      key = `alg:${h.def.name}:${h.ctx ?? ''}`;
      [urgency, why] = h.def.q === 'quantum-vulnerable' && h.ctx === 'hybrid'
        ? ['LOW', `Classical component next to a post-quantum algorithm in the same file (likely a hybrid). In a correct hybrid the PQ half carries quantum security; verify the combiner. Alone it would be: ${h.def.urgency}.`]
        : h.def.q === 'quantum-vulnerable' && h.ctx === 'fallback'
          ? ['MEDIUM', 'Classical group offered as fallback next to a hybrid PQ group: only clients without PQ support use it, and their sessions stay exposed to harvest-now-decrypt-later.']
          : h.ctx === 'lockfile'
            ? [h.def.urgency === 'CRITICAL' ? 'HIGH' : h.def.urgency, `Listed in a lockfile (direct or transitive dependency): presence, not proof of use. How it is used is decided by the code findings. As direct use it would be: ${h.def.urgency}.`]
            : [h.def.urgency, h.def.why];
    } else if (h.kind === 'lib') { key = `lib:${h.eco}:${h.name}`; urgency = 'UNKNOWN'; why = h.note ?? ''; }
    else if (h.kind === 'proto') { key = `proto:${h.name}:${h.perFile ? file : ''}`; urgency = h.urgency; why = h.why; }
    else { key = `mat:${h.name}:${file}`; urgency = h.urgency; why = h.why; }
    let a = this.aggs.get(key);
    if (!a) {
      a = { key, hit: h, urgency, why: new Set(), occ: [], count: 0, location: h.kind === 'proto' && h.perFile ? file : h.kind === 'mat' ? file : undefined, versions: new Set(), suites: new Set() };
      this.aggs.set(key, a);
    }
    a.urgency = a.count === 0 ? urgency : worst(a.urgency, urgency);
    if (why) a.why.add(why);
    if (h.kind === 'proto') { h.versions?.forEach((v) => a.versions.add(v)); h.suites?.forEach((s) => a.suites.add(s)); }
    a.count++;
    if (a.occ.length < MAX_OCC) a.occ.push(occ);
  }
}
const MAX_OCC = 50;

function scanText(text: string, lang: Lang, rel: string, col: Collector) {
  const fileHits: { h: Hit; occ: Occ }[] = [];
  const rules = lang === 'pem' ? [] : RULES.filter((r) => r.langs.includes(lang) && (!r.gate || r.gate.test(text)));
  let lineNo = 0;
  let start = 0;
  while (start <= text.length) {
    let end = text.indexOf('\n', start);
    if (end < 0) end = text.length;
    lineNo++;
    let line = text.slice(start, Math.min(end, start + MAX_LINE));
    if (line.endsWith('\r')) line = line.slice(0, -1);
    start = end + 1;
    if (line.includes('-----BEGIN ')) {
      PEM_RE.lastIndex = 0;
      let pm: RegExpExecArray | null;
      while ((pm = PEM_RE.exec(line))) {
        const h = pemHit(pm[1]);
        fileHits.push({ h, occ: { location: rel, line: lineNo, symbol: h.symbol, additionalContext: 'PEM header (body not read)' } });
      }
    }
    for (const r of rules) {
      r.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = r.re.exec(line))) {
        if (m[0] === '') { r.re.lastIndex++; continue; }
        const sym = (r.symbol ? r.symbol(m) : m[0].trim()).slice(0, 120);
        for (const h of r.out(m)) fileHits.push({ h, occ: { location: rel, line: lineNo, symbol: h.symbol ?? sym, additionalContext: `${lang}: ${r.label}` } });
      }
    }
    if (end === text.length) break;
  }
  // Hybrid context: a classical primitive next to a PQ primitive of the same kind in one file is most likely half of a hybrid.
  // Not applied to dependency manifests (co-listed crates say nothing about how they are combined) or TLS configs
  // (cipher suites and groups are alternatives; groupHits marks classical fallback explicitly), and a UV-PQ
  // import alone does not make other classical code in the same file part of a hybrid.
  const isPq = (d: AlgDef) => d.q === 'post-quantum' || d.q === 'pq-hybrid';
  const manifest = ['cargo', 'npmdeps', 'pubspec', 'pydeps', 'jvmdeps', 'gomod', 'config'].includes(lang);
  const lockfile = /(^|\/)(Cargo\.lock|pubspec\.lock|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum)$/.test(rel);
  const pqKem = !manifest && fileHits.some(({ h }) => h.kind === 'alg' && isPq(h.def) && ['kem', 'key-agree'].includes(h.def.primitive));
  const pqSig = !manifest && fileHits.some(({ h }) => h.kind === 'alg' && isPq(h.def) && h.def.primitive === 'signature');
  for (const { h, occ } of fileHits) {
    if (h.kind === 'alg' && !h.ctx && lockfile) { col.add({ ...h, ctx: 'lockfile' }, occ, rel); continue; }
    if (h.kind === 'alg' && !h.ctx && h.def.q === 'quantum-vulnerable') {
      const p = h.def.primitive;
      const hybrid = ((p === 'key-agree' || p === 'pke' || p === 'kem') && pqKem) || (p === 'signature' && pqSig) || (p === 'unknown' && (pqKem || pqSig));
      if (hybrid) { col.add({ ...h, ctx: 'hybrid' }, occ, rel); continue; }
    }
    if (h.kind === 'mat' && h.alg) col.add({ kind: 'alg', def: h.alg }, occ, rel);
    col.add(h, occ, rel);
  }
}

function walk(root: string, col: Collector, stats: ScanStats) {
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop()!;
    let entries: Dirent[];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name.toLowerCase())) { stats.dirsSkipped++; continue; }
        stack.push(full);
        continue;
      }
      if (!e.isFile()) continue;
      const rel = relative(root, full).split(sep).join('/');
      if (NEVER_OPEN(e.name)) { stats.filesNeverOpened++; continue; }
      if (KEYSTORE.test(e.name)) {
        stats.keystoresListed++;
        const fmt = /\.(p12|pfx)$/i.test(e.name) ? 'PKCS#12' : /\.bks$/i.test(e.name) ? 'BKS' : /\.jceks$/i.test(e.name) ? 'JCEKS' : 'JKS';
        col.add({ kind: 'mat', name: `Keystore (${fmt}, not opened)`, mtype: 'key', assetType: 'related-crypto-material', format: fmt, urgency: 'UNKNOWN',
          why: 'Keystore file found by name; never opened by this scanner. Inventory its key types with the owning tool (keytool / openssl) in a controlled environment.' },
        { location: rel, additionalContext: 'file name only (not opened)' }, rel);
        continue;
      }
      const lang = langOf(e.name);
      if (!lang) continue;
      let size: number;
      try { size = statSync(full).size; } catch { continue; }
      if (size > MAX_FILE) { stats.filesSkippedLarge++; continue; }
      let text: string;
      try { text = readFileSync(full, 'utf8'); } catch { continue; }
      if (text.slice(0, 1024).includes('\u0000')) continue;
      if (IGNORE_MARKER.test(text.split('\n', 10).join('\n'))) { stats.filesIgnoredByMarker++; continue; }
      stats.filesScanned++;
      scanText(text, lang, rel, col);
    }
  }
}

// ---------------------------------------------------------------- CycloneDX 1.7 assembly
//
// 1.7 deprecates `curve`, `algorithmRef`, `subjectPublicKeyRef` and `cryptoRefArray`; this emitter uses
// `ellipticCurve`, `algorithmFamily` and `relatedCryptographicAssets` instead. Family and curve values are
// taken from the 1.7 registry (cryptography-defs.schema.json, algorithmFamiliesEnum / ellipticCurvesEnum);
// anything not in the registry (e.g. X-Wing, other hybrids) is emitted without a family, never a guessed one.

const FAMILY_RULES: [RegExp, string][] = [
  [/^(X-Wing|MLKEM1024-P384|X25519MLKEM768|UV-PQ hybrid|DHKEM)/, ''],
  [/^ML-KEM/, 'ML-KEM'], [/^ML-DSA/, 'ML-DSA'], [/^SLH-DSA/, 'SLH-DSA'], [/^(LMS|HSS)\b/, 'LMS'], [/^XMSS/, 'XMSS'],
  [/^(Ed25519|Ed448|EdDSA)/, 'EdDSA'], [/^ECDSA/, 'ECDSA'], [/^(ECDH|X25519|X448|XDH)/, 'ECDH'], [/^ECIES/, 'ECIES'],
  [/^DH \(finite field\)|^FFDH/, 'FFDH'], [/^DSA\b/, 'DSA'], [/^BLS/, 'BLS'],
  [/^RSA-OAEP|^RSAES-OAEP/, 'RSAES-OAEP'], [/^RSA-PSS|^RSASSA-PSS/, 'RSASSA-PSS'], [/^RSASSA-PKCS1/, 'RSASSA-PKCS1'], [/^RSAES-PKCS1/, 'RSAES-PKCS1'],
  [/^3DES/, '3DES'], [/^DES\b/, 'DES'], [/^AES/, 'AES'], [/^ChaCha20/, 'ChaCha20'], [/^RC2\b/, 'RC2'], [/^RC4\b/, 'RC4'],
  [/^Poly1305/, 'Poly1305'], [/^HMAC/, 'HMAC'], [/^KMAC/, 'KMAC'], [/^CMAC/, 'CMAC'], [/^HKDF/, 'HKDF'], [/^PBKDF2/, 'PBKDF2'], [/^bcrypt/, 'bcrypt'],
  [/^SHA-?1\b/, 'SHA-1'], [/^SHA3|^SHA-3|^SHAKE/, 'SHA-3'], [/^SHA-?(224|256|384|512)/, 'SHA-2'], [/^MD5/, 'MD5'], [/^MD4/, 'MD4'], [/^BLAKE2/, 'BLAKE2'], [/^BLAKE3/, 'BLAKE3'],
];
/** CycloneDX 1.7 algorithmFamily for a display name, or undefined when the registry has no family for it. */
export function algorithmFamilyOf(name: string): string | undefined {
  for (const [re, fam] of FAMILY_RULES) if (re.test(name)) return fam || undefined;
  return undefined;
}
const CURVES: Record<string, string> = {
  'P-256': 'nist/P-256', 'P-384': 'nist/P-384', 'P-521': 'nist/P-521', secp256k1: 'secg/secp256k1',
  Curve25519: 'other/Curve25519', Curve448: 'other/Curve448', 'BLS12-381': 'bls/BLS12-381',
};
/** CycloneDX 1.7 ellipticCurve (registry "family/name") for an internal curve name. */
export function ellipticCurveOf(curve: string | undefined, name: string): string | undefined {
  if (!curve) return undefined;
  if (/^Ed25519/.test(name)) return 'other/Ed25519';
  if (/^Ed448/.test(name)) return 'other/Ed448';
  return CURVES[curve];
}
const rel = (type: string, ...refs: (string | undefined)[]) => refs.filter((r): r is string => !!r).map((ref) => ({ type, ref }));

const P = (name: string, value: string | number) => ({ name: `uvpq:cbom:${name}`, value: String(value) });
const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 80);
const clean = <T extends object>(o: T): T => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && !(Array.isArray(v) && !v.length))) as T;

function toolVersion(): string {
  try { return JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version as string; } catch { return '0.0.0'; }
}

type Component = Record<string, unknown>;

function algorithmComponent(ref: string, d: AlgDef, name: string): Component {
  return {
    type: 'cryptographic-asset', 'bom-ref': ref, name,
    cryptoProperties: { assetType: 'algorithm', algorithmProperties: clean({
      primitive: d.primitive, algorithmFamily: algorithmFamilyOf(d.name), parameterSetIdentifier: d.param,
      ellipticCurve: ellipticCurveOf(d.curve, d.name), mode: d.mode, padding: d.padding,
      classicalSecurityLevel: d.classical, nistQuantumSecurityLevel: d.nistQ }) },
  };
}

function buildComponents(col: Collector): { components: Component[]; refs: Map<string, string> } {
  const used = new Set<string>();
  const refOf = (base: string) => { let r = base, i = 2; while (used.has(r)) r = `${base}-${i++}`; used.add(r); return r; };
  const refs = new Map<string, string>();
  const algRefByName = new Map<string, string>();
  const out: Component[] = [];
  const aggs = [...col.aggs.values()].sort((a, b) => rank(a.urgency) - rank(b.urgency) || a.key.localeCompare(b.key));
  // Algorithms first so materials can reference them.
  for (const a of aggs.filter((x) => x.hit.kind === 'alg')) {
    const h = a.hit as AlgHit;
    const name = h.ctx === 'hybrid' ? `${h.def.name} (hybrid component)` : h.ctx === 'fallback' ? `${h.def.name} (classical fallback)` : h.ctx === 'lockfile' ? `${h.def.name} (lockfile dependency)` : h.def.name;
    const ref = refOf(`crypto/algorithm/${slug(name)}`);
    refs.set(a.key, ref);
    if (!h.ctx) algRefByName.set(h.def.name, ref);
  }
  for (const a of aggs) {
    const h = a.hit;
    const props = [P('migrationUrgency', a.urgency), ...[...a.why].map((w) => P('rationale', w)), P('occurrenceCount', a.count)];
    const evidence = { occurrences: a.occ.map((o) => clean({ ...o })) };
    let c: Component;
    if (h.kind === 'alg') {
      const name = h.ctx === 'hybrid' ? `${h.def.name} (hybrid component)` : h.ctx === 'fallback' ? `${h.def.name} (classical fallback)` : h.ctx === 'lockfile' ? `${h.def.name} (lockfile dependency)` : h.def.name;
      c = algorithmComponent(refs.get(a.key)!, h.def, name);
      props.splice(1, 0, P('quantumStatus', h.ctx === 'hybrid' ? 'classical-half-of-hybrid' : h.def.q));
      props.push(...frameworkProps(h.def));
    } else if (h.kind === 'lib') {
      c = { type: 'library', 'bom-ref': refOf(`lib/${h.eco}/${slug(h.name)}`), name: h.name, purl: h.eco === 'npm' || h.eco === 'cargo' || h.eco === 'pypi' || h.eco === 'pub' ? `pkg:${h.eco}/${h.name.replace('@', '%40')}` : undefined };
      props.splice(0, 1, P('role', 'cryptographic library (version not resolved)'));
      c = clean(c);
    } else if (h.kind === 'proto') {
      const name = a.location ? `${h.name} configuration (${a.location})` : h.name;
      const versions = [...a.versions];
      c = { type: 'cryptographic-asset', 'bom-ref': refOf(`crypto/protocol/${slug(name)}`), name,
        cryptoProperties: { assetType: 'protocol', protocolProperties: clean({ type: h.ptype, version: versions.length ? versions.join(' ') : undefined,
          cipherSuites: a.suites.size ? [...a.suites].map((s) => ({ name: s })) : undefined }) } };
    } else {
      const algRef = h.alg ? algRefByName.get(h.alg.name) : undefined;
      const name = `${h.name} (${a.location})`;
      c = h.assetType === 'certificate'
        ? { type: 'cryptographic-asset', 'bom-ref': refOf(`crypto/certificate/${slug(name)}`), name, cryptoProperties: { assetType: 'certificate', certificateProperties: { certificateFormat: 'X.509' } } }
        : { type: 'cryptographic-asset', 'bom-ref': refOf(`crypto/material/${slug(name)}`), name,
          cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: clean({ type: h.mtype, format: h.format, relatedCryptographicAssets: rel('algorithm', algRef) }) } };
    }
    c.evidence = evidence;
    c.properties = props;
    out.push(c);
  }
  return { components: out, refs };
}

async function tlsComponents(targets: string[]): Promise<Component[]> {
  const out: Component[] = [];
  for (const t of targets) {
    const r = await probeTls(t);
    const loc = `tls://${r.target}`;
    const ev = { occurrences: [{ location: loc, additionalContext: 'live TLS probe (tools/scan.ts logic)' }] };
    const base = slug(r.target);
    if (r.error && !r.protocol) {
      out.push({ type: 'cryptographic-asset', 'bom-ref': `crypto/protocol/tls-endpoint-${base}`, name: `TLS endpoint ${r.target}`,
        cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'tls' } }, evidence: ev,
        properties: [P('migrationUrgency', 'UNKNOWN'), P('rationale', `Probe failed: ${r.error}`)] });
      continue;
    }
    const groupRef = `crypto/algorithm/tls-group-${base}`;
    const g = r.pqKeyExchange ? classifyAlgorithm('X25519MLKEM768', 'kex')! : def('ECDHE (classical TLS group)', 'key-agree', 'quantum-vulnerable', 'CRITICAL', R.kex, { nistQ: 0 });
    out.push({ ...algorithmComponent(groupRef, g, `${g.name} @ ${r.target}`), evidence: ev, properties: [P('migrationUrgency', g.urgency), P('rationale', g.why)] });
    const certRefs: string[] = [];
    r.chain.forEach((e, i) => {
      const kd = classifyAlgorithm(e.key.replace(/^ECDSA /, 'ecdsa-'), 'sig') ?? def(`key (${e.key})`, 'unknown', 'unknown', 'UNKNOWN', R.unknown);
      const keyRef = `crypto/algorithm/tls-cert-key-${base}-${i}`;
      const certRef = `crypto/certificate/tls-${base}-${i}`;
      certRefs.push(certRef);
      const nva = Date.parse(e.notAfter);
      out.push({ ...algorithmComponent(keyRef, kd, `${kd.name} (${e.isCa ? 'CA' : 'leaf'} key, ${r.target})`), evidence: ev, properties: [P('migrationUrgency', kd.urgency), P('rationale', kd.why)] });
      out.push({ type: 'cryptographic-asset', 'bom-ref': certRef, name: `${e.isCa ? 'CA' : 'Leaf'} certificate ${e.subject || '(no CN)'} (${r.target})`,
        cryptoProperties: { assetType: 'certificate', certificateProperties: clean({ subjectName: e.subject || undefined, issuerName: e.issuer || undefined,
          notValidAfter: Number.isFinite(nva) ? new Date(nva).toISOString() : undefined, certificateFormat: 'X.509', relatedCryptographicAssets: rel('publicKey', keyRef) }) },
        evidence: ev, properties: [P('migrationUrgency', 'HIGH'), P('rationale', 'WebPKI certificate with a classical signature/key; post-quantum WebPKI certificates are not yet deployable. ' + IR8547 + '.')] });
    });
    out.push({ type: 'cryptographic-asset', 'bom-ref': `crypto/protocol/tls-endpoint-${base}`, name: `TLS endpoint ${r.target}`,
      cryptoProperties: { assetType: 'protocol', protocolProperties: clean({ type: 'tls', version: r.protocol?.replace(/^TLSv/, '') ?? undefined, relatedCryptographicAssets: [...rel('algorithm', groupRef), ...rel('certificate', ...certRefs)] }) },
      evidence: ev, properties: [P('migrationUrgency', r.pqKeyExchange ? 'OK' : 'CRITICAL'), ...r.findings.map((f) => P('tlsFinding', f))] });
  }
  return out;
}

export interface CbomOptions { tls?: string[]; now?: Date }

/** Scan a directory (read-only) and optional TLS endpoints; return a CycloneDX 1.7 CBOM object. */
export async function generateCbom(dir: string | null, opts: CbomOptions = {}): Promise<Record<string, unknown>> {
  const col = new Collector();
  const stats: ScanStats = { filesIgnoredByMarker: 0, filesScanned: 0, filesSkippedLarge: 0, filesNeverOpened: 0, keystoresListed: 0, dirsSkipped: 0 };
  const root = dir ? resolve(dir) : null;
  if (root) {
    if (!statSync(root).isDirectory()) throw new Error(`not a directory: ${dir}`);
    walk(root, col, stats);
  }
  const { components } = buildComponents(col);
  components.push(...(await tlsComponents(opts.tls ?? [])));
  const urgOf = (c: Component) => (c.properties as { name: string; value: string }[]).find((p) => p.name === 'uvpq:cbom:migrationUrgency')?.value as Urgency | undefined;
  const sortKey = (c: Component) => (c.type === 'library' ? 99 : rank(urgOf(c) ?? 'UNKNOWN'));
  components.sort((a, b) => sortKey(a) - sortKey(b)); // stable: keeps name order within a rank
  const counts: Record<Urgency, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0, OK: 0 };
  for (const c of components) {
    if (c.type !== 'cryptographic-asset') continue;
    const u = (c.properties as { name: string; value: string }[]).find((p) => p.name === 'uvpq:cbom:migrationUrgency')?.value as Urgency | undefined;
    if (u) counts[u]++;
  }
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: (opts.now ?? new Date()).toISOString(),
      tools: { components: [{ type: 'application', name: 'uvpq-cbom', version: toolVersion(), publisher: 'United Valuta', description: 'Static CBOM scanner from the UV-PQ programme (tools/cbom.ts)' }] },
      component: { type: 'application', 'bom-ref': 'scan-root', name: root ? basename(root) : 'tls-endpoints' },
      properties: [
        P('urgencyPolicy', 'CRITICAL = quantum-vulnerable key establishment / encryption (harvest-now-decrypt-later); HIGH = quantum-vulnerable signatures or public keys of undetermined use, and classically broken primitives (MD5, SHA-1, DES, 3DES, RC4, ECB); MEDIUM = AES-128 or unknown AES size for long-term data, 112-bit strength, HMAC-SHA-1, 64-bit block ciphers, classical TLS fallback groups; LOW = SHA-256-class hashes/MACs, PBKDF2/bcrypt, classical half of a detected hybrid; OK = AES-256, ChaCha20-Poly1305, SHA-384+, memory-hard KDFs, ML-KEM / ML-DSA / SLH-DSA and hybrids; UNKNOWN = not determinable statically.'),
        P('reference', 'NIST IR 8547 (final), Transition to Post-Quantum Cryptography Standards, Oct 2026: quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH) deprecated after 2030 and disallowed after 2035; 112-bit symmetric security disallowed in 2030 and SHA-1 disallowed in FIPS-validated modules after 2030 (section 4.1.3). https://csrc.nist.gov/pubs/ir/8547/final'),
        P('reference', 'EU Coordinated Implementation Roadmap for the transition to PQC, NIS Cooperation Group, 23 Jun 2025 (property euRoadmap). https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography'),
        P('reference', 'The PQC Migration Handbook, AIVD / CWI / TNO, revised and extended 2nd edition, Dec 2024: quantum weakness score 0/1/2 (section 2.2) and Table 4.2 (properties nlHandbookQuantumWeakness, nlHandbookLevel). For an application, the score is the highest of its algorithms, except for a hybrid-AND construction, where it is the lowest. https://www.aivd.nl/documenten/publicaties/2024/12/3/het-pqc-migratie-handboek'),
        P('reference', 'ECCG Agreed Cryptographic Mechanisms v3.0, Dec 2026, EUCC (property eccgAcm3). https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en'),
        P('reference', 'NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), Aug 2024. https://csrc.nist.gov/projects/post-quantum-cryptography'),
        P('disclaimer', 'Static, heuristic inventory: it can miss uses (dynamic algorithm names, binaries, transitive code) and report false positives (comments, dead code, tests). Urgency is a triage aid, not a compliance verdict or certification. No algorithm or system is described as quantum-proof.'),
        P('safety', 'Read-only. PEM blocks: header type only, bodies never read into the output. Never opened: .env*, key.properties, keystores (listed by name only), anything under UnitedValuta-Keys. Skipped: node_modules, target, build, dist, .git, .dart_tool, .gradle, __pycache__, files > 2 MB.'),
        P('filesScanned', stats.filesScanned), P('filesSkippedLarge', stats.filesSkippedLarge), P('filesNeverOpened', stats.filesNeverOpened),
        P('keystoresListed', stats.keystoresListed), P('filesIgnoredByMarker', stats.filesIgnoredByMarker), P('dirsSkipped', stats.dirsSkipped),
        ...URGENCY_ORDER.map((u) => P(`count:${u}`, counts[u])),
      ],
    },
    components,
  };
}

// ---------------------------------------------------------------- framework mapping (A7 / A9)
// Each entry was read from the primary document on 2026-12-27; the source and section are in the text itself.
// Only mechanisms these documents name are mapped; anything else gets no property (not "not agreed").
const EU_ROADMAP = 'EU Coordinated Implementation Roadmap for the transition to PQC (NIS Cooperation Group, 23 Jun 2025, section 4): transition high-risk use cases by 31-12-2030, medium-risk by 31-12-2035, low-risk as far as feasible by 31-12-2035; use standardised and tested hybrid solutions whenever feasible and suitable';

/** NL PQC Migration Handbook (AIVD/CWI/TNO, 2nd ed. Dec 2024, section 2.2): quantum weakness score 0 / 1 / 2. */
export function handbookWeakness(d: AlgDef): '0' | '1' | '2' | undefined {
  if (d.q === 'quantum-vulnerable') return '2';
  if (d.q === 'post-quantum' || d.q === 'pq-hybrid') return '0';
  if (d.q === 'symmetric') return '1';
  return undefined;
}

/** NL PQC Migration Handbook Table 4.2 (recommended / acceptable parameter sets). */
export function handbookLevel(d: AlgDef): string | undefined {
  const n = d.name;
  if (/^ML-KEM-1024$|^ML-DSA-87$/.test(n)) return 'recommended (Table 4.2), in hybrid combination';
  if (/^ML-KEM-768$|^ML-DSA-65$/.test(n)) return 'acceptable (Table 4.2), in hybrid combination';
  if (/^SLH-DSA/.test(n) && d.nistQ === 5) return 'recommended (Table 4.2)';
  if (/^SLH-DSA/.test(n) && (d.nistQ === 3 || d.nistQ === 1)) return 'acceptable (Table 4.2)';
  return undefined;
}

/** ECCG Agreed Cryptographic Mechanisms v3.0 (Dec 2026): R = recommended, A = admissible (both "agreed"). */
export function eccgAcm3(d: AlgDef): string | undefined {
  const n = d.name;
  if (/^(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)$/.test(n)) return 'R: TLS 1.3 supported group (section 7, TLS v1.3 Supported Groups)';
  if (/^ML-KEM-(768|1024)$/.test(n)) return 'R, but shall be combined with a classical mechanism (Notes 62, 63)';
  if (/^ML-DSA-(65|87)$/.test(n)) return 'R, but should not be used standalone: combine with a classical signature (Notes 52, 57)';
  if (/^SLH-DSA/.test(n) && (d.nistQ === 3 || d.nistQ === 5)) return 'R, standalone allowed (Notes 53, 54)';
  if (/^SLH-DSA/.test(n) && d.nistQ === 1) return 'not agreed: only SLH-DSA security levels 3 and 5 are agreed (Note 53)';
  if (/^(LMS|HSS|XMSS)/.test(n)) return 'R, standalone allowed; state management required (Notes 54, 55)';
  if (/^(X-Wing|MLKEM1024-P384)$/.test(n)) return 'components agreed (ML-KEM R; X25519 / P-384 A); combiner has the one-step shape of section 3.9 / SP 800-227 4.6.2 but no SP 800-56C counter prefix (docs/EU_PROFILE.md)';
  if (/^(X25519|X448|ECDH|EdDSA|Ed25519|Ed448|ECDSA)\b/.test(n)) return 'A (admissible); quantum-vulnerable: where quantum resistance is required, combine with a quantum-resistant mechanism (Notes 51, 61)';
  return undefined;
}

export function frameworkProps(d: AlgDef) {
  const out = [];
  const hw = handbookWeakness(d);
  if (hw) out.push(P('nlHandbookQuantumWeakness', hw));
  const hl = handbookLevel(d);
  if (hl) out.push(P('nlHandbookLevel', hl));
  if (d.q === 'quantum-vulnerable') out.push(P('euRoadmap', EU_ROADMAP));
  const e = eccgAcm3(d);
  if (e) out.push(P('eccgAcm3', e));
  return out;
}

// ---------------------------------------------------------------- summary

/** Human-readable summary of a CBOM produced by generateCbom. */
export function renderSummary(bom: Record<string, unknown>): string {
  const meta = bom.metadata as { timestamp: string; component: { name: string }; properties: { name: string; value: string }[] };
  const prop = (n: string) => meta.properties.find((p) => p.name === `uvpq:cbom:${n}`)?.value ?? '0';
  const comps = bom.components as Component[];
  const urg = (c: Component) => ((c.properties as { name: string; value: string }[]) ?? []).find((p) => p.name === 'uvpq:cbom:migrationUrgency')?.value ?? '-';
  const cnt = (c: Component) => ((c.properties as { name: string; value: string }[]) ?? []).find((p) => p.name === 'uvpq:cbom:occurrenceCount')?.value ?? '1';
  const assetType = (c: Component) => (c.cryptoProperties as { assetType: string } | undefined)?.assetType ?? 'library';
  const first = (c: Component) => {
    const o = (c.evidence as { occurrences: Occ[] } | undefined)?.occurrences ?? [];
    const f = o[0];
    return f ? `${f.location}${f.line ? ':' + f.line : ''}${o.length > 1 ? `  (+${Number(cnt(c)) - 1} more)` : ''}` : '';
  };
  const lines: string[] = [];
  lines.push(`UV-PQ CBOM summary: ${meta.component.name}   (CycloneDX ${bom.specVersion}, ${meta.timestamp})`);
  lines.push(`files scanned ${prop('filesScanned')}, skipped >2MB ${prop('filesSkippedLarge')}, never opened ${prop('filesNeverOpened')}, keystores listed by name ${prop('keystoresListed')}, skipped dirs ${prop('dirsSkipped')}, ignored by marker ${prop('filesIgnoredByMarker')}`);
  lines.push('assets by urgency: ' + URGENCY_ORDER.map((u) => `${u} ${prop('count:' + u)}`).join('  '));
  lines.push('');
  const assets = comps.filter((c) => c.type === 'cryptographic-asset');
  for (const c of assets) {
    const ap = (c.cryptoProperties as { algorithmProperties?: { primitive?: string } }).algorithmProperties;
    lines.push(`${urg(c).padEnd(9)} ${assetType(c).padEnd(24)} ${String(c.name).slice(0, 52).padEnd(52)} ${(ap?.primitive ?? '').padEnd(12)} ${first(c)}`);
  }
  const libs = comps.filter((c) => c.type === 'library');
  if (libs.length) {
    lines.push('');
    lines.push(`crypto libraries (${libs.length}): ` + libs.map((c) => `${c.name} [${String(c['bom-ref']).split('/')[1]}, ${cnt(c)}x]`).join(', '));
  }
  lines.push('');
  lines.push('Urgency basis: NIST IR 8547 (quantum-vulnerable public key deprecated after 2030, disallowed after 2035).');
  lines.push('Static heuristic triage, not a compliance verdict. Nothing here is "quantum-proof".');
  return lines.join('\n');
}

// ---------------------------------------------------------------- CLI

if (import.meta.main) {
  const args = process.argv.slice(2);
  let dir: string | null = null, out: string | null = null, summary = false;
  const tls: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--tls') tls.push(args[++i] ?? '');
    else if (a === '--out') out = args[++i] ?? null;
    else if (a === '--summary') summary = true;
    else if (a === '--help' || a === '-h') { console.log('usage: node tools/cbom.ts <dir> [--tls host[:port] ...] [--out cbom.json] [--summary]'); process.exit(0); }
    else if (a.startsWith('--')) { console.error(`unknown option ${a}`); process.exit(2); }
    else dir = a;
  }
  if ((!dir && !tls.length) || tls.some((t) => !t) || (args.includes('--out') && !out)) {
    console.error('usage: node tools/cbom.ts <dir> [--tls host[:port] ...] [--out cbom.json] [--summary]');
    process.exit(2);
  }
  const bom = await generateCbom(dir, { tls });
  if (out) writeFileSync(out, JSON.stringify(bom, null, 1) + '\n');
  if (summary) console.log(renderSummary(bom));
  if (!out && !summary) console.log(JSON.stringify(bom, null, 1));
  else if (out) console.error(`CBOM written to ${out} (${(bom.components as unknown[]).length} components)`);
}
