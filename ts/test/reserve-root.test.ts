// Reserve root suite (Lab R8 item 3, 2026-12-31): 0x0102 reserve roots in a format /2 root set. They count only
// together with the 0x0104 quorum in the revocation of 0x0104 (activation), and alone once that revocation is accepted.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as uv from '../src/index.ts';
import {
  Exit, buildManifest, canonicalManifest, certifyReleaseKey, encodeRootSet, generateRole, parseRootSet, signManifest, signRootSetUpdate,
  verifyRelease, RESERVE_ROOT_SUITE, ROOTSET_FORMAT_RESERVE,
} from '../tools/release-sign.ts';
import { encodeRevocation, signRevocation, verifyRevocation } from '../tools/suite-revocation.ts';

const [A, B, C] = [generateRole('root'), generateRole('root'), generateRole('root')];
const [X, Y, Z] = [generateRole('reserve-root'), generateRole('reserve-root'), generateRole('reserve-root')];
const setR = encodeRootSet({ version: 1, k: 2, roots: [A.publicKey, B.publicKey, C.publicKey], reserve: { k: 2, roots: [X.publicKey, Y.publicKey, Z.publicKey] } });
const plain = encodeRootSet({ version: 1, k: 2, roots: [A.publicKey, B.publicKey, C.publicKey] });
const t0 = 1_800_000_000_000;
const st = (sequence: number, reason: 'baseline' | 'drill' | 'break', sig: number[]) =>
  encodeRevocation({ rootSetVersion: 1, sequence, issuedAtMs: t0 + sequence, reason, kem: [], sig, aead: [] });
const base = st(1, 'baseline', []);
const act = st(2, 'break', [uv.SigSuite.SLHDSA256S_ED25519]);
const both = st(3, 'break', [uv.SigSuite.MLDSA87_ED25519, uv.SigSuite.SLHDSA256S_ED25519]);

test('format /2 root set: canonical round trip; reserve roots must be 0x0102; format /1 bytes unchanged', () => {
  const s = parseRootSet(setR);
  assert.equal(s.reserve?.k, 2);
  assert.equal(s.reserve?.roots.every((r) => r.suite === RESERVE_ROOT_SUITE), true);
  assert.ok(setR.toString().startsWith(`{"format":"${ROOTSET_FORMAT_RESERVE}"`));
  assert.ok(plain.toString().startsWith('{"format":"uv-release-rootset/1"'));
  assert.equal(parseRootSet(plain).reserve, undefined);
  assert.throws(() => encodeRootSet({ version: 1, k: 2, roots: [A.publicKey, B.publicKey], reserve: { k: 1, roots: [C.publicKey] } }), /reserve root must be a 0x0102/);
  assert.throws(() => encodeRootSet({ version: 1, k: 2, roots: [A.publicKey, B.publicKey], reserve: { k: 2, roots: [X.publicKey] } }), /reserveK must be 1..n/);
  assert.throws(() => parseRootSet(Buffer.from(setR.toString().replace('"reserveK":2', '"reserveK":0'))), /reserveK/);
});

test('activation: revoking 0x0104 needs both quorums; the reserve alone cannot act before it', () => {
  const s0 = { sequence: 1, statement: base };
  assert.throws(() => verifyRevocation(setR, act, [signRevocation(A, act), signRevocation(B, act)], s0), /needs both quorums: 0 of required 2 reserve root/);
  assert.throws(() => verifyRevocation(setR, act, [signRevocation(X, act), signRevocation(Y, act)], s0), /quorum: 0 of required 2 roots/);
  const sAct = [signRevocation(A, act), signRevocation(B, act), signRevocation(X, act), signRevocation(Y, act)];
  assert.equal(verifyRevocation(setR, act, sAct, s0).sequence, 2);
  // Without a reserve root suite the 0x0104 quorum revokes 0x0104 as before.
  assert.equal(verifyRevocation(plain, act, sAct.slice(0, 2), s0).sequence, 2);
  // After activation: the reserve alone decides; the 0x0104 roots no longer count.
  const next = st(3, 'break', [uv.SigSuite.MLDSA65_ED25519, uv.SigSuite.SLHDSA256S_ED25519]);
  const s1 = { sequence: 2, statement: act };
  assert.throws(() => verifyRevocation(setR, next, [signRevocation(A, next), signRevocation(C, next)], s1), /quorum: 0 of required 2 reserve roots/);
  assert.equal(verifyRevocation(setR, next, [signRevocation(Y, next), signRevocation(Z, next)], s1).sequence, 3);
});

test('releases: before activation the 0x0104 roots certify; after it only the reserve roots; a reserve root is never the release key', async () => {
  const d = mkdtempSync(join(tmpdir(), 'uvpq-reserve-root-'));
  try {
    const dist = join(d, 'dist');
    mkdirSync(dist);
    writeFileSync(join(dist, 'app.bin'), Buffer.alloc(1000, 3));
    const release = generateRole('release');
    let seq = 0;
    const rel = async () => {
      const m = canonicalManifest(await buildManifest({ product: 'uv-lab', version: `1.0.${++seq}`, channel: 'lab', sequence: seq, dir: dist, createdAt: '2027-01-01T00:00:00.000Z' }));
      return { manifest: m, signature: signManifest(release, m) };
    };
    const run = async (cert: Buffer, revocation: Buffer, rootSet = setR, rootUpdates: Buffer[] = []) => {
      const r = await rel();
      return verifyRelease({ rootSet, rootUpdates, cert, manifest: r.manifest, signature: r.signature, dir: dist, statePath: join(d, `s${seq}.json`), product: 'uv-lab', channel: 'lab', nowMs: Date.parse('2027-01-02T00:00:00.000Z'), revocation: { sequence: Number(JSON.parse(revocation.toString()).sequence), statement: revocation } });
    };
    const certP = certifyReleaseKey({ roots: [A, B], release, issuedAtMs: t0 });
    const certR = certifyReleaseKey({ roots: [X, Y], release, issuedAtMs: t0 + 1 });
    assert.equal((await run(certP, base)).exit, Exit.OK, 'primary mode: 0x0104 roots');
    assert.equal((await run(certR, base)).exit, Exit.QUORUM, 'primary mode: reserve roots alone do not count');
    assert.equal((await run(certR, act)).exit, Exit.OK, 'reserve mode: reserve roots certify');
    assert.equal((await run(certP, act)).exit, Exit.QUORUM, 'reserve mode: 0x0104 roots no longer count');
    let v = await run(certR, act, plain);
    assert.equal(v.exit, Exit.CHAIN, 'no reserve root suite: 0x0104 revoked refuses every release');
    assert.match(v.message, /root suite 0x0104 is revoked/);
    v = await run(certR, both);
    assert.equal(v.exit, Exit.CHAIN);
    assert.match(v.message, /both revoked/);
    const certX = certifyReleaseKey({ roots: [X, Y], release: X, issuedAtMs: t0 + 2 });
    const r = await rel();
    v = await verifyRelease({ rootSet: setR, cert: certX, manifest: r.manifest, signature: signManifest(X, r.manifest), dir: dist, statePath: join(d, 'x.json'), product: 'uv-lab', channel: 'lab', nowMs: Date.parse('2027-01-02T00:00:00.000Z'), revocation: { sequence: 2, statement: act } });
    assert.equal(v.exit, Exit.CHAIN);
    assert.match(v.message, /a root key cannot be the release key/);
    // Root-set update in reserve mode: signed by the reserve roots of the current set.
    const setR2 = encodeRootSet({ version: 2, k: 2, roots: [A.publicKey, B.publicKey, C.publicKey], reserve: { k: 2, roots: [X.publicKey, Y.publicKey, Z.publicKey] } });
    assert.equal((await run(certR, act, setR, [signRootSetUpdate(setR2, [Y, Z])])).exit, Exit.OK, 'reserve mode: update signed by reserve roots');
    assert.equal((await run(certR, act, setR, [signRootSetUpdate(setR2, [A, B])])).exit, Exit.QUORUM, 'reserve mode: update signed by 0x0104 roots');
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
