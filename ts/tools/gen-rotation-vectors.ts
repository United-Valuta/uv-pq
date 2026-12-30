// Cross-implementation vectors for sequenced rotation statements (kind 0x31, SPEC §7.2a, Lab R4-1). The TypeScript
// tool makes and self-checks them; rust/uvpq/tests/rotation_seq.rs checks the same bytes with the Rust port.
// Throwaway keys only. Each case: a stored state, a statement, and the expected class (accept or the error class),
// so both implementations must agree on accept AND refuse; for accept also the next state.
import { writeFileSync } from 'node:fs';
import { Writer } from '../src/encoding.ts';
import {
  Kind, RotationReason, SigSuite, UvPqError, decodePublicKey, encodePublicKey, generateKemKey, generateSigKey, issueRotation, issueRotationSequenced,
  newRotationState, verifyRotationOrdered,
} from '../src/index.ts';
import type { PublicKey, RotationState, SecretKey } from '../src/index.ts';
import { signInternal, writeHeader } from '../src/objects.ts';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const auth = generateSigKey(SigSuite.MLDSA65_ED25519);
const other = generateSigKey(SigSuite.MLDSA65_ED25519);
const [A, B, C, D] = [generateKemKey(), generateKemKey(), generateKemKey(), generateKemKey()];
const [S1, S2] = [generateSigKey(SigSuite.MLDSA65_ED25519), generateSigKey(SigSuite.MLDSA65_ED25519)];
const t0 = 1_800_000_000_000n;
const rot = (o: PublicKey, n: PublicKey, seq: bigint, opt: { by?: SecretKey; reason?: number; t?: bigint; newSecret?: SecretKey } = {}) =>
  issueRotationSequenced({ authority: opt.by ?? auth, oldKey: o, newKey: n, newSecret: opt.newSecret, sequence: seq, issuedAtMs: opt.t ?? t0 + seq, oldKeyNotAfterMs: (opt.t ?? t0 + seq) + 1000n, reason: opt.reason ?? RotationReason.Scheduled });
// A correctly signed statement with fields the issuer refuses (sequence 0, reason 4, time order, kind mismatch).
const forge = (o: PublicKey, n: PublicKey, seq: bigint, reason: number, t: bigint, notAfter: bigint, pop?: SecretKey) => {
  const tbs = new Writer().bytes(encodePublicKey(o)).bytes(encodePublicKey(n)).u64(seq).u64(t).u64(notAfter).u8(reason).done();
  return writeHeader(new Writer(), Kind.RotationStatementSeq, auth.suite).raw(tbs).bytes(signInternal(auth, 'uvpq-rotation/seq', tbs))
    .bytes(pop ? signInternal(pop, 'uvpq-rotation/seq', tbs) : Buffer.alloc(0)).done();
};
const flip = (b: Buffer, i: number) => { const c = Buffer.from(b); c[i]! ^= 0x01; return c; };

const s0 = newRotationState(auth.publicKey.kid, A.publicKey.kid);
const ab = rot(A.publicKey, B.publicKey, 1n);
const s1 = verifyRotationOrdered(ab, auth.publicKey, s0).state;
const bc = rot(B.publicKey, C.publicKey, 2n, { reason: RotationReason.Compromise });
const s2 = verifyRotationOrdered(bc, auth.publicKey, s1).state;
const sigLine = newRotationState(auth.publicKey.kid, S1.publicKey.kid);
const sigRot = rot(S1.publicKey, S2.publicKey, 1n, { newSecret: S2 });
// The sequence field sits after the two length-prefixed key objects; flip its low byte (unsigned change).
const seqOffset = (st: Buffer) => { let o = 4 + 1 + 1 + 2; for (let i = 0; i < 2; i++) o += 4 + st.readUInt32BE(o); return o + 7; };

type St = { authority: string; current: string; sequence: string; statement?: string; retired: string[] };
const enc = (s: RotationState, authority: PublicKey = auth.publicKey): St =>
  ({ authority: hex(encodePublicKey(authority)), current: hex(s.currentKid), sequence: s.sequence.toString(), ...(s.statement ? { statement: hex(s.statement) } : {}), retired: s.retired.map(hex) });
type Case = { name: string; state: St; statement: string; expect: string; next?: { current: string; sequence: string } };
const cases: Case[] = [];
const add = (name: string, state: St, statement: Buffer, expect: string) => cases.push({ name, state, statement: hex(statement), expect });

add('first rotation of a KEM line', enc(s0), ab, 'accept');
add('next rotation (compromise)', enc(s1), bc, 'accept');
add('idempotent replay of the stored statement', enc(s1), ab, 'accept');
add('gap in the sequence is allowed', enc(s2), rot(C.publicKey, D.publicKey, 5n), 'accept');
add('signing-key line with proof of possession', enc(sigLine), sigRot, 'accept');
add('rollback: pre-compromise statement after the compromise rotation', enc(s2), ab, 'rollback');
add('equivocation: other new key, same sequence', enc(s1), rot(A.publicKey, D.publicKey, 1n), 'equivocation');
add('equivocation: same keys, other time, same sequence', enc(s1), rot(A.publicKey, B.publicKey, 1n, { t: t0 + 99n }), 'equivocation');
add('chain: newer sequence not from the current key', enc(s2), rot(A.publicKey, D.publicKey, 3n), 'chain');
add('re-activation of a retired key', enc(s2), rot(C.publicKey, B.publicKey, 3n), 're-activation');
add('re-activation of the line\'s first key', enc(s2), rot(C.publicKey, A.publicKey, 3n), 're-activation');
add('re-activation: new key equals the current key', enc(s2), rot(C.publicKey, C.publicKey, 3n), 're-activation');
add('signed by another authority', enc(s0), rot(A.publicKey, B.publicKey, 1n, { by: other }), 'signature');
add('authority is not the line\'s authority', enc(s0, other.publicKey), ab, 'authority');
add('unsigned change of the sequence', enc(s1), flip(bc, seqOffset(bc)), 'signature');
const legacy = (o: PublicKey, n: PublicKey, t: bigint) => issueRotation({ authority: auth, oldKey: o, newKey: n, issuedAtMs: t, oldKeyNotAfterMs: t + 1000n, reason: 1 });
add('legacy unsequenced statement (kind 0x30) on a new line', enc(s0), legacy(A.publicKey, B.publicKey, t0), 'downgrade');
add('downgrade replay: old 0x30 statement after 0x31 rotations (would undo the compromise rotation)', enc(s2), legacy(A.publicKey, B.publicKey, t0), 'downgrade');
add('downgrade: newer, validly signed 0x30 from the current key cannot advance the state', enc(s2), legacy(C.publicKey, D.publicKey, t0 + 100n), 'downgrade');
add('signed sequence 0', enc(s0), forge(A.publicKey, B.publicKey, 0n, 1, t0, t0 + 1000n), 'parse');
add('signed reason 4', enc(s0), forge(A.publicKey, B.publicKey, 1n, 4, t0, t0 + 1000n), 'parse');
add('signed not-after before issued-at', enc(s0), forge(A.publicKey, B.publicKey, 1n, 1, t0, t0 - 1n), 'parse');
add('signed KEM to signing-key kind change', enc(s0), forge(A.publicKey, S2.publicKey, 1n, 1, t0, t0 + 1000n, S2), 'parse');
add('KEM rotation with an unexpected proof', enc(s0), forge(A.publicKey, B.publicKey, 1n, 1, t0, t0 + 1000n, S2), 'parse');
add('signing-key rotation without proof of possession', enc(sigLine), forge(S1.publicKey, S2.publicKey, 1n, 1, t0, t0 + 1000n), 'parse'); // empty proof does not parse as a signature
add('truncated', enc(s0), ab.subarray(0, ab.length - 1), 'parse');
add('trailing byte', enc(s0), Buffer.concat([ab, Buffer.from([0])]), 'parse');
add('header suite swapped', enc(s0), (() => { const c = Buffer.from(ab); c.writeUInt16BE(SigSuite.MLDSA87_ED25519, 6); return c; })(), 'parse');
add('state: sequence without stored statement', { ...enc(s1), statement: undefined } as St, bc, 'state');
add('state: stored statement has another sequence', { ...enc(s2), statement: hex(ab) }, rot(C.publicKey, D.publicKey, 3n), 'state');
add('state: sequence 0 with a stored statement', { ...enc(s0), statement: hex(ab) }, ab, 'state');

const klass = (e: unknown) => {
  if (!(e instanceof UvPqError)) throw e;
  if (e.code === 'SIGNER_UNKNOWN') return 'authority';
  if (e.code === 'BAD_SIGNATURE') return 'signature';
  if (e.code === 'KEY') { const m = /^(?:KEY: )?(state|equivocation|rollback|chain|re-activation|downgrade):/.exec(e.message); if (m) return m[1]!; }
  return 'parse';
};
const dec = (s: St): RotationState => ({
  authorityKid: Buffer.alloc(0), currentKid: Buffer.from(s.current, 'hex'), sequence: BigInt(s.sequence),
  ...(s.statement ? { statement: Buffer.from(s.statement, 'hex') } : {}), retired: s.retired.map((h) => Buffer.from(h, 'hex')),
});
for (const k of cases) {
  const authority = decodePublicKey(Buffer.from(k.state.authority, 'hex'), Kind.SigPublicKey);
  const st = { ...dec(k.state), authorityKid: auth.publicKey.kid };
  let got: string;
  try {
    const r = verifyRotationOrdered(Buffer.from(k.statement, 'hex'), authority, st);
    got = 'accept';
    k.next = { current: hex(r.state.currentKid), sequence: r.state.sequence.toString() };
  } catch (e) { got = klass(e); }
  if (got !== k.expect) throw new Error(`TS self-check: ${k.name}: got ${got}, want ${k.expect}`);
}
writeFileSync(new URL('../../vectors/uvpq-rotation-seq-vectors.json', import.meta.url),
  JSON.stringify({ about: 'UV-PQ sequenced rotation statements (kind 0x31), cross-implementation vectors (TS verifyRotationOrdered = Rust keys::verify_rotation_ordered). Throwaway keys. state.authority is the public key passed as authority; the state\'s own authority kid is lineAuthorityKid. expect = accept or the error class (authority, state, parse, signature, equivocation, rollback, chain, re-activation, downgrade); next = the state after an accepted case.', lineAuthorityKid: hex(auth.publicKey.kid), cases }, null, 1) + '\n');
console.log(`wrote ${cases.length} cases; TypeScript self-check passed`);
