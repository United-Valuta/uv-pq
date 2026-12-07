// SLH-DSA PK.root consistency check (attack-lab F-10).
//
// An SLH-DSA secret key is SK.seed || SK.prf || PK.seed || PK.root (FIPS 205 §9.1).
// OpenSSL 3.5 imports it without recomputing PK.root and Node exposes no seeded
// keygen, so a corrupted PK.root would be accepted and only show up as signatures
// that never verify. This recomputes PK.root exactly as slh_keygen_internal
// (FIPS 205 Alg. 18) does — xmss_node (Alg. 9) over wots_pkGen (Alg. 6) and chain
// (Alg. 5) — with the SHA2 instantiation of PRF/F/H/T_l (FIPS 205 §11.2), using
// only node:crypto SHA-256 / SHA-512. No new primitive: this is the standard's own
// key-generation path, cross-checked in tests against OpenSSL-generated keys.

import * as nc from 'node:crypto';

interface SlhShape {
  n: number;
  hp: number; // h' (XMSS tree height)
  d: number; // hypertree layers
  len: number; // WOTS+ chains (lg_w = 4, w = 16)
}

const SHAPES: Record<string, SlhShape> = {
  'slh-dsa-sha2-128s': { n: 16, hp: 9, d: 7, len: 35 },
  'slh-dsa-sha2-256s': { n: 32, hp: 8, d: 8, len: 67 },
};

const WOTS_HASH = 0;
const WOTS_PK = 1;
const TREE = 2;
const WOTS_PRF = 5;
const W = 16;

/** Recompute PK.root from SK.seed and PK.seed (FIPS 205 Alg. 18, SHA2 parameter sets). */
export function slhComputeRoot(pqType: string, sk: Uint8Array): Buffer {
  const s = SHAPES[pqType];
  if (!s) throw new Error(`no SLH-DSA shape for ${pqType}`);
  const { n, hp, d, len } = s;
  if (sk.length !== 4 * n) throw new Error('SLH-DSA secret key length');
  const skSeed = sk.subarray(0, n);
  const pkSeed = sk.subarray(2 * n, 3 * n);

  // PK.seed || toByte(0, 64 - n) (SHA-256) / toByte(0, 128 - n) (SHA-512) is one full
  // block, so hash it once and copy the state per call.
  const pre256 = nc.createHash('sha256').update(pkSeed).update(Buffer.alloc(64 - n));
  const pre512 = n === 16 ? pre256 : nc.createHash('sha512').update(pkSeed).update(Buffer.alloc(128 - n));

  // Compressed address ADRSc (22 bytes, FIPS 205 §11.2): layer(1) || tree(8) || type(1) ||
  // keypair(4) || chain/treeHeight(4) || hash/treeIndex(4). Tree address is 0 for the top
  // XMSS tree, layer is d - 1.
  const adrs = Buffer.alloc(22);
  adrs[0] = d - 1;
  const setType = (t: number) => { adrs[9] = t; adrs.fill(0, 10); };
  const hashN = (pre: nc.Hash, ...m: Uint8Array[]): Buffer => {
    const h = pre.copy().update(adrs);
    for (const x of m) h.update(x);
    return h.digest().subarray(0, n);
  };

  const wotsPk = (i: number): Buffer => {
    const tmp: Buffer[] = new Array(len);
    for (let c = 0; c < len; c++) {
      setType(WOTS_PRF);
      adrs.writeUInt32BE(i, 10);
      adrs.writeUInt32BE(c, 14);
      let x = hashN(pre256, skSeed); // PRF
      setType(WOTS_HASH);
      adrs.writeUInt32BE(i, 10);
      adrs.writeUInt32BE(c, 14);
      for (let j = 0; j < W - 1; j++) {
        adrs.writeUInt32BE(j, 18);
        x = hashN(pre256, x); // F
      }
      tmp[c] = x;
    }
    setType(WOTS_PK);
    adrs.writeUInt32BE(i, 10);
    return hashN(pre512, ...tmp); // T_len
  };

  // xmss_node(0, h') computed bottom-up with a stack (same result as the recursion).
  const stack: { z: number; node: Buffer }[] = [];
  for (let i = 0; i < 1 << hp; i++) {
    let node = wotsPk(i);
    let z = 0;
    let idx = i;
    while (stack.length > 0 && stack[stack.length - 1].z === z) {
      const left = stack.pop()!.node;
      z += 1;
      idx >>= 1;
      setType(TREE);
      adrs.writeUInt32BE(z, 14);
      adrs.writeUInt32BE(idx, 18);
      node = hashN(pre512, left, node); // H
    }
    stack.push({ z, node });
  }
  return stack[0].node;
}
