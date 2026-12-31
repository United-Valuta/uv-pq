// Cross-implementation vectors for signed suite revocation (frontrunner U2, 2026-12-24). The TypeScript tool makes
// and checks them; rust/uvpq/tests/revocation.rs checks the same bytes with the Rust port. Throwaway roots only.
// Each case: expected "accept" or the error class, so both implementations must agree on accept AND refuse.
import { writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { BundleType, encodeBundle, encodeRootSet, generateRole, ROOTSET_CONTEXT } from './release-sign.ts';
import { encodeRevocation, signRevocation, verifyRevocation, verifyRevocationChain, type SuiteRevocation } from './suite-revocation.ts';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const [a, b, c, d] = [generateRole('root'), generateRole('root'), generateRole('root'), generateRole('root')];
const rootSet = encodeRootSet({ version: 1, k: 2, roots: [a.publicKey, b.publicKey, c.publicKey] });
// Root set 2 (a rotation: a leaves, d joins) for the restore rule (Lab R8-9). Cases with pinned: 2 verify under it.
const rootSet2 = encodeRootSet({ version: 2, k: 2, roots: [b.publicKey, c.publicKey, d.publicKey] });
// Lab R8-14: the signed root-set update 1 -> 2 (k = 2 roots of set 1: a, b), so a verifier pinned to set 1 reaches
// set 2 only through it; and a FORGED set 2 (one outsider root e, k 1) in an update signed by e alone.
const rootSetBundle = (set: Buffer, signers: uv.SecretKey[]) => encodeBundle({ type: BundleType.RootSet, statement: Buffer.from(set), pop: Buffer.alloc(0), signatures: signers.map((r) => uv.sign(r, ROOTSET_CONTEXT, set)) });
const update12 = rootSetBundle(rootSet2, [a, b]);
const e = generateRole('root');
const forgedSet2 = encodeRootSet({ version: 2, k: 1, roots: [e.publicKey] });
const forgedUpdate = rootSetBundle(forgedSet2, [e]);
// Lab R8 item 3: a root set with a reserve root suite (0x0102: x, y, z, k 2). pinned: 3 cases verify under it.
const [x, y, z] = [generateRole('reserve-root'), generateRole('reserve-root'), generateRole('reserve-root')];
const rootSetR = encodeRootSet({ version: 1, k: 2, roots: [a.publicKey, b.publicKey, c.publicKey], reserve: { k: 2, roots: [x.publicKey, y.publicKey, z.publicKey] } });
const t0 = 1_800_000_000_000;
const st = (seq: number, kem: number[], sig: number[], aead: number[] = []): SuiteRevocation =>
  ({ rootSetVersion: 1, sequence: seq, issuedAtMs: t0 + seq, reason: 'drill', kem, sig, aead });
const r1 = encodeRevocation(st(1, [], [0x0101]));
const r2 = encodeRevocation(st(2, [0x0001, 0x0004], [0x0101], [0x0202]));
const r3 = encodeRevocation(st(3, [], [0x0101]));                                   // drops kem 1 and 4: un-revoke
const rAll = encodeRevocation(st(3, [1, 2, 3, 4], [0x0101, 0x0102, 0x0103, 0x0104, 0x0105], [0x0201, 0x0202]));
const rV2 = encodeRevocation({ ...st(1, [], [0x0101]), rootSetVersion: 2 });
const s1 = [signRevocation(a, r1), signRevocation(b, r1)];
const s2 = [signRevocation(b, r2), signRevocation(c, r2)];
const sAll = [signRevocation(a, rAll), signRevocation(c, rAll)];
const out = signRevocation(d, r1);
// Lab R8-9 restore rule. State after r2 (root set 1): kem 1+4, sig 0x0101, aead 0x0202 revoked.
const v2 = (seq: number, reason: SuiteRevocation['reason'], kem: number[], sig: number[], aead: number[] = []): SuiteRevocation =>
  ({ rootSetVersion: 2, sequence: seq, issuedAtMs: t0 + seq, reason, kem, sig, aead });
const rRestore = encodeRevocation(v2(3, 'restore', [], []));                         // restores everything
const rRestoreKeep = encodeRevocation(v2(3, 'restore', [], [0x0101]));               // restores all but sig 0x0101
const rRestoreSame = encodeRevocation({ ...st(3, [], []), reason: 'restore' });      // restore under the same set 1
// Lab R8-13: "baseline" = a signed state that may list no suites; cumulative like the other reasons.
const rBase = encodeRevocation({ ...st(1, [], []), reason: 'baseline' });
const rAfterBase = encodeRevocation(st(2, [], [0x0101]));
const rBaseDrop = encodeRevocation({ ...st(3, [], []), reason: 'baseline' });            // after r2: drops suites
const sBase = [signRevocation(a, rBase), signRevocation(b, rBase)];
const sAfterBase = [signRevocation(b, rAfterBase), signRevocation(c, rAfterBase)];
const rForged = encodeRevocation(v2(3, 'restore', [], []));                              // same bytes as rRestore
const sForged = [signRevocation(e, rForged)];
// Reserve activation: revoking 0x0104 under rootSetR needs both quorums; afterwards the reserve alone decides.
const rAct = encodeRevocation(st(2, [], [0x0104]));
const rActNext = encodeRevocation(st(3, [], [0x0101, 0x0104]));
const rBothRoots = encodeRevocation(st(3, [], [0x0102, 0x0104]));
const sAct = [signRevocation(a, rAct), signRevocation(b, rAct), signRevocation(x, rAct), signRevocation(y, rAct)];
const sActPrimary = sAct.slice(0, 2);
const sActReserve = sAct.slice(2);
const sActOneReserve = sAct.slice(0, 3);
const sNextPrimary = [signRevocation(a, rActNext), signRevocation(c, rActNext)];
const sNextReserve = [signRevocation(y, rActNext), signRevocation(z, rActNext)];
const rR1 = encodeRevocation(st(2, [], [0x0101]));
const sR1Reserve = [signRevocation(x, rR1), signRevocation(y, rR1)];
const rDropV2 = encodeRevocation(v2(3, 'drill', [], [0x0101]));                      // drops suites without "restore"
const rCumV2 = encodeRevocation(v2(3, 'drill', [0x0001, 0x0004], [0x0101], [0x0202])); // cumulative under set 2
const rOld = encodeRevocation(st(4, [0x0001, 0x0004], [0x0101], [0x0202]));          // set 1 after a set-2 statement
const sRestore = [signRevocation(b, rRestore), signRevocation(d, rRestore)];
const sRestoreKeep = [signRevocation(c, rRestoreKeep), signRevocation(d, rRestoreKeep)];
const sRestoreSame = [signRevocation(a, rRestoreSame), signRevocation(b, rRestoreSame)];
const sCumV2 = [signRevocation(b, rCumV2), signRevocation(d, rCumV2)];
const sOld = [signRevocation(a, rOld), signRevocation(c, rOld)];
const sRestoreOldSet = [signRevocation(a, rRestore), sRestore[0]!];                   // a is not in set 2
const edit = (r: Buffer, from: string, to: string) => { const t = r.toString(); if (!t.includes(from)) throw new Error(from); return hex(Buffer.from(t.replace(from, to))); };

type Case = { name: string; statement: string; signatures: string[]; state: { sequence: number; statement?: string }; expect: string; pinned?: 2 | 3 };
const cases: Case[] = [
  { name: 'k distinct roots accept', statement: hex(r1), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'accept' },
  { name: 'cumulative next statement accept (kem 0x0004, aead 0x0202 revocable)', statement: hex(r2), signatures: s2.map(hex), state: { sequence: 1, statement: hex(r1) }, expect: 'accept' },
  { name: 'idempotent replay accept', statement: hex(r1), signatures: s1.map(hex), state: { sequence: 1, statement: hex(r1) }, expect: 'accept' },
  { name: 'every registry id incl. reserved AEAD 0x0202 accept', statement: hex(rAll), signatures: sAll.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'accept' },
  { name: 'one root', statement: hex(r1), signatures: [hex(s1[0]!)], state: { sequence: 0 }, expect: 'quorum' },
  { name: 'duplicated root', statement: hex(r1), signatures: [hex(s1[0]!), hex(s1[0]!)], state: { sequence: 0 }, expect: 'quorum' },
  { name: 'outsider root', statement: hex(r1), signatures: [hex(s1[0]!), hex(out)], state: { sequence: 0 }, expect: 'quorum' },
  { name: 'policy test: kid of a pinned root with its suite id set to 0x0102 (refused by the root policy before kid matching; R5-2 kid+suite rule is defence in depth)', statement: hex(r1), signatures: [hex(s1[0]!), (() => { const c = Buffer.from(s1[1]!); c.writeUInt16BE(0x0102, 6); return hex(c); })()], state: { sequence: 0 }, expect: 'quorum' },
  { name: 'signatures over another statement', statement: hex(r2), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'quorum' },
  { name: 'rollback', statement: hex(r1), signatures: s1.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'rollback' },
  { name: 'equivocation', statement: hex(r1), signatures: s1.map(hex), state: { sequence: 1, statement: hex(r2) }, expect: 'equivocation' },
  { name: 'un-revoke (previous taken from state)', statement: hex(r3), signatures: [], state: { sequence: 2, statement: hex(r2) }, expect: 'un-revoke' },
  { name: 'state with sequence but no statement', statement: hex(r2), signatures: s2.map(hex), state: { sequence: 1 }, expect: 'state' },
  { name: 'state statement sequence differs from state sequence (R29-2)', statement: hex(r2), signatures: s2.map(hex), state: { sequence: 1, statement: hex(r2) }, expect: 'state' },
  { name: 'root-set version mismatch', statement: hex(rV2), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'version' },
  { name: 'more than 64 signatures', statement: hex(r1), signatures: Array(65).fill(hex(s1[0]!)), state: { sequence: 0 }, expect: 'size' },
  { name: 'statement over 16 KiB', statement: hex(Buffer.concat([r1, Buffer.alloc(16 * 1024 + 1 - r1.length, 0x20)])), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'size' },
  { name: 'non-canonical (space)', statement: edit(r1, '"drill"', '"drill" '), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'parse' },
  { name: 'unknown reason', statement: edit(r1, '"drill"', '"other"'), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'parse' },
  { name: 'all lists empty', statement: edit(r1, '"sig":[257]', '"sig":[]'), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'parse' },
  { name: 'unknown suite id', statement: edit(r1, '"sig":[257]', '"sig":[30583]'), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'parse' },
  { name: 'id above u16 (0x10101)', statement: edit(r1, '"sig":[257]', '"sig":[65793]'), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'parse' },
  { name: 'unassigned ids next to the registry (kem 5, sig 0x0106, aead 0x0203)', statement: edit(r1, '"kem":[],"sig":[257],"aead":[]', '"kem":[5],"sig":[262],"aead":[515]'), signatures: s1.map(hex), state: { sequence: 0 }, expect: 'parse' },
  { name: 'not ascending', statement: edit(r2, '"kem":[1,4]', '"kem":[4,1]'), signatures: s2.map(hex), state: { sequence: 0 }, expect: 'parse' },
  // Lab R8-9 restore rule
  { name: 'R8-9 restore under a newer root set restores every suite accept', statement: hex(rRestore), signatures: sRestore.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'accept', pinned: 2 },
  { name: 'R8-9 restore under a newer root set keeping sig 0x0101 revoked accept', statement: hex(rRestoreKeep), signatures: sRestoreKeep.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'accept', pinned: 2 },
  { name: 'R8-9 idempotent replay of an accepted restore accept', statement: hex(rRestore), signatures: sRestore.map(hex), state: { sequence: 3, statement: hex(rRestore) }, expect: 'accept', pinned: 2 },
  { name: 'R8-9 rotation keeps the state: cumulative statement under set 2 accept', statement: hex(rCumV2), signatures: sCumV2.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'accept', pinned: 2 },
  { name: 'R8-9 dropping suites under a newer set without reason restore', statement: hex(rDropV2), signatures: [], state: { sequence: 2, statement: hex(r2) }, expect: 'un-revoke', pinned: 2 },
  { name: 'R8-9 restore under the same root set', statement: hex(rRestoreSame), signatures: sRestoreSame.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'restore' },
  { name: 'R8-13 fresh install (nothing accepted) accepts the current restore, which lists the suites still revoked', statement: hex(rRestoreKeep), signatures: sRestoreKeep.map(hex), state: { sequence: 0 }, expect: 'accept', pinned: 2 },
  { name: 'R8-13 baseline listing no suites accept', statement: hex(rBase), signatures: sBase.map(hex), state: { sequence: 0 }, expect: 'accept' },
  { name: 'R8-13 revocation after a baseline accept', statement: hex(rAfterBase), signatures: sAfterBase.map(hex), state: { sequence: 1, statement: hex(rBase) }, expect: 'accept' },
  { name: 'R8-13 a baseline cannot drop revoked suites', statement: hex(rBaseDrop), signatures: [], state: { sequence: 2, statement: hex(r2) }, expect: 'un-revoke' },
  { name: 'R8 reserve root suite: revoking 0x0104 signed by both quorums (activation) accept', statement: hex(rAct), signatures: sAct.map(hex), state: { sequence: 1, statement: hex(rBase) }, expect: 'accept', pinned: 3 },
  { name: 'R8 reserve root suite: revoking 0x0104 signed by the 0x0104 roots alone', statement: hex(rAct), signatures: sActPrimary.map(hex), state: { sequence: 1, statement: hex(rBase) }, expect: 'quorum', pinned: 3 },
  { name: 'R8 reserve root suite: revoking 0x0104 signed by the reserve roots alone (before activation)', statement: hex(rAct), signatures: sActReserve.map(hex), state: { sequence: 1, statement: hex(rBase) }, expect: 'quorum', pinned: 3 },
  { name: 'R8 reserve root suite: activation with one reserve root short', statement: hex(rAct), signatures: sActOneReserve.map(hex), state: { sequence: 1, statement: hex(rBase) }, expect: 'quorum', pinned: 3 },
  { name: 'R8 reserve root suite: before activation the reserve alone cannot revoke another suite', statement: hex(rR1), signatures: sR1Reserve.map(hex), state: { sequence: 1, statement: hex(rBase) }, expect: 'quorum', pinned: 3 },
  { name: 'R8 reserve root suite: after activation the reserve alone decides accept', statement: hex(rActNext), signatures: sNextReserve.map(hex), state: { sequence: 2, statement: hex(rAct) }, expect: 'accept', pinned: 3 },
  { name: 'R8 reserve root suite: after activation the 0x0104 roots no longer count', statement: hex(rActNext), signatures: sNextPrimary.map(hex), state: { sequence: 2, statement: hex(rAct) }, expect: 'quorum', pinned: 3 },
  { name: 'R8 reserve root suite: accepted state with both root suites revoked is refused', statement: hex(rBothRoots), signatures: [], state: { sequence: 3, statement: hex(rBothRoots) }, expect: 'state', pinned: 3 },
  { name: 'R8-14 restore signed by the roots of a forged set 2 (verified under the real set 2)', statement: hex(rForged), signatures: sForged.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'quorum', pinned: 2 },
  { name: 'R8-9 restore signed by a root that left the set', statement: hex(rRestore), signatures: sRestoreOldSet.map(hex), state: { sequence: 2, statement: hex(r2) }, expect: 'quorum', pinned: 2 },
  { name: 'R8-9 statement for an older root set than the accepted one', statement: hex(rOld), signatures: sOld.map(hex), state: { sequence: 3, statement: hex(rCumV2) }, expect: 'rollback' },
];

// Error classes by message prefix; the Rust test maps its errors the same way.
const klass = (m: string) => m.startsWith('quorum') ? 'quorum' : m.startsWith('rollback') ? 'rollback' : m.startsWith('equivocation') ? 'equivocation'
  : m.startsWith('un-revoke') ? 'un-revoke' : m.startsWith('restore') ? 'restore' : (m.startsWith('state has') || m.startsWith('root suite 0x0104 and reserve root suite 0x0102 are both revoked')) ? 'state' : m.startsWith('statement is for root set') ? 'version'
  : (m.startsWith('too many signatures') || m.startsWith('statement too large')) ? 'size' : 'parse';
// Self-check in TypeScript before writing: every case must behave as stated.
for (const k of cases) {
  let got: string;
  try {
    verifyRevocation(k.pinned === 2 ? rootSet2 : k.pinned === 3 ? rootSetR : rootSet, Buffer.from(k.statement, 'hex'), k.signatures.map((h) => Buffer.from(h, 'hex')),
      { sequence: k.state.sequence, statement: k.state.statement ? Buffer.from(k.state.statement, 'hex') : undefined });
    got = 'accept';
  } catch (e) { got = klass((e as Error).message.replace(/^.*?: (?=(quorum|rollback|equivocation|un-revoke|restore|state has|statement|too many))/, '')); }
  if (got !== k.expect) throw new Error(`TS self-check: ${k.name}: got ${got}, want ${k.expect}`);
  if (k.pinned === 2) { // Lab R8-14: the same verdict through the pinned set 1 plus the signed update
    let got2: string;
    try {
      verifyRevocationChain(rootSet, [update12], Buffer.from(k.statement, 'hex'), k.signatures.map((h) => Buffer.from(h, 'hex')),
        { sequence: k.state.sequence, statement: k.state.statement ? Buffer.from(k.state.statement, 'hex') : undefined });
      got2 = 'accept';
    } catch (e) { got2 = klass((e as Error).message.replace(/^.*?: (?=(quorum|rollback|equivocation|un-revoke|restore|state has|statement|too many))/, '')); }
    if (got2 !== k.expect) throw new Error(`TS self-check (chain): ${k.name}: got ${got2}, want ${k.expect}`);
  }
}
// Lab R8-14: a forged set 2 is refused as an update (quorum), so its restore never verifies through the chain; the
// raw form (verifyRevocation with the forged set handed in) would accept it, which is why the C ABI takes the chain.
try {
  verifyRevocationChain(rootSet, [forgedUpdate], rForged, sForged, { sequence: 2, statement: r2 });
  throw new Error('TS self-check: forged root-set update was accepted');
} catch (err) { if (!/root quorum not met/.test((err as Error).message)) throw err; }
verifyRevocation(forgedSet2, rForged, sForged, { sequence: 2, statement: r2 });
// Signatures are stored once in a table and referenced by index (SLH-DSA-256s signatures are ~29 KB each).
const table: string[] = [];
const ref = (h: string) => { let i = table.indexOf(h); if (i < 0) { i = table.length; table.push(h); } return i; };
const packed = cases.map((k) => ({ ...k, signatures: k.signatures.map(ref) }));
writeFileSync(new URL('../../vectors/uvpq-suite-revocation-vectors.json', import.meta.url),
  JSON.stringify({ about: 'UV-PQ signed suite revocation, cross-implementation vectors (TS tools/suite-revocation.ts = Rust release::verify_revocation). Throwaway roots. state.statement is the statement accepted before; the no-un-revoke check reads it. pinned: 2 = verify under rootSet2 (a rotation of rootSet; Lab R8-9 restore rule), otherwise rootSet; rootSet2Update = the root-set bundle 1 -> 2 signed by k roots of rootSet, so pinned: 2 cases can also be verified as rootSet + [rootSet2Update] (verify_revocation_chain, C ABI, Lab R8-14); forgedRootSet2 / forgedUpdate = a set 2 of one outsider root in an update signed only by it, which the chain must refuse (quorum); pinned: 3 = verify under rootSetReserve (format /2, reserve root suite 0x0102, k 2; Lab R8 reserve root: revoking 0x0104 needs both quorums, afterwards the reserve alone). expect = accept or the error class (quorum, rollback, equivocation, un-revoke, restore, state, version, size, parse).', rootSet: hex(rootSet), rootSet2: hex(rootSet2), rootSet2Update: hex(update12), rootSetReserve: hex(rootSetR), forgedRootSet2: hex(forgedSet2), forgedUpdate: hex(forgedUpdate), signatures: table, cases: packed }, null, 1) + '\n');
console.log(`wrote ${cases.length} cases; TypeScript self-check passed`);
