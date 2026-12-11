// Writes vectors/frodokem1344shake-kat0.json: known-answer test 0 of FrodoKEM-1344-SHAKE from the FrodoKEM team's
// reference implementation (microsoft/PQCrypto-LWEKE, FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp), in a compact form
// for UV-PQ suite 0x0004:
// * the NIST AES-256 CTR_DRBG output the reference KAT generator feeds to KeyGen (112 bytes: s || seedSE || z)
//   and to Encaps (96 bytes: mu || salt), derived here from the KAT seed with OpenSSL AES-256-ECB;
// * SHA3-256 of the expected pk, sk and ct, and the expected shared secret in full.
// Usage: node ts/tools/gen-frodo-kat-vector.ts <PQCkemKAT_43088_shake.rsp (at least its first entry)>
import * as nc from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

export const KAT_SOURCE = 'https://github.com/microsoft/PQCrypto-LWEKE/blob/master/FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp';

/** NIST SP 800-90A AES-256 CTR_DRBG without derivation function, as in the NIST PQC KAT generator (rng.c). */
export class NistKatDrbg {
  private key = Buffer.alloc(32);
  private v = Buffer.alloc(16);
  constructor(seed: Buffer) {
    if (seed.length !== 48) throw new Error('seed must be 48 bytes');
    this.update(seed);
  }
  private block(): Buffer {
    for (let j = 15; j >= 0; j--) {
      if (this.v[j] === 0xff) this.v[j] = 0;
      else {
        this.v[j]++;
        break;
      }
    }
    const c = nc.createCipheriv('aes-256-ecb', this.key, null);
    c.setAutoPadding(false);
    return Buffer.concat([c.update(this.v), c.final()]);
  }
  private update(provided?: Buffer): void {
    const t = Buffer.concat([this.block(), this.block(), this.block()]);
    if (provided) for (let i = 0; i < 48; i++) t[i] ^= provided[i];
    this.key = t.subarray(0, 32);
    this.v = Buffer.from(t.subarray(32));
  }
  randombytes(n: number): Buffer {
    const out: Buffer[] = [];
    for (let got = 0; got < n; got += 16) out.push(this.block());
    this.update();
    return Buffer.concat(out).subarray(0, n);
  }
}

function firstEntry(rsp: string): Record<string, string> {
  const e: Record<string, string> = {};
  for (const line of rsp.split(/\r?\n/)) {
    const m = /^(\w+) = (.*)$/.exec(line.trim());
    if (!m) continue;
    if (m[1] === 'count' && 'count' in e) break;
    e[m[1]] = m[2].trim();
  }
  return e;
}

const sha3 = (hex: string) => nc.createHash('sha3-256').update(Buffer.from(hex, 'hex')).digest('hex');

if (process.argv[1]?.endsWith('gen-frodo-kat-vector.ts')) {
  const file = process.argv[2];
  if (!file) throw new Error('usage: node ts/tools/gen-frodo-kat-vector.ts <PQCkemKAT_43088_shake.rsp>');
  const rsp = fs.readFileSync(file, 'utf8');
  if (!rsp.startsWith('# FrodoKEM-1344-SHAKE')) throw new Error('not the FrodoKEM-1344-SHAKE KAT file');
  const e = firstEntry(rsp);
  const drbg = new NistKatDrbg(Buffer.from(e.seed, 'hex'));
  const keygen = drbg.randombytes(112);
  const encaps = drbg.randombytes(96);
  const out = {
    description: 'FrodoKEM-1344-SHAKE known-answer test 0 (ISO/IEC 18033-2 Amd 2 salted FrodoKEM), compact form for UV-PQ suite 0x0004',
    source: KAT_SOURCE,
    generator: 'ts/tools/gen-frodo-kat-vector.ts (NIST AES-256 CTR_DRBG via OpenSSL)',
    count: 0,
    seed: e.seed.toLowerCase(),
    keygen_randomness: keygen.toString('hex'),
    encaps_randomness: encaps.toString('hex'),
    pk_len: e.pk.length / 2,
    sk_len: e.sk.length / 2,
    ct_len: e.ct.length / 2,
    pk_sha3_256: sha3(e.pk),
    sk_sha3_256: sha3(e.sk),
    ct_sha3_256: sha3(e.ct),
    ss: e.ss.toLowerCase(),
  };
  const dst = path.join(import.meta.dirname, '..', '..', 'vectors', 'frodokem1344shake-kat0.json');
  fs.writeFileSync(dst, JSON.stringify(out, null, 2) + '\n');
  console.log(`wrote ${dst}`);
}
