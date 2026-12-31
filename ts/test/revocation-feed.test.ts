// Revocation feed (Lab R8 item 4): canonical format, verification against the installed root set and stored state.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as uv from '../src/index.ts';
import { encodeRootSet, generateRole, signRootSetUpdate } from '../tools/release-sign.ts';
import { encodeFeed, fetchFeed, main, parseFeed, pullExit, pullFeed } from '../tools/revocation-feed.ts';
import { encodeRevocation, signRevocation } from '../tools/suite-revocation.ts';

const [A, B, C, D] = [generateRole('root'), generateRole('root'), generateRole('root'), generateRole('root')];
const set1 = encodeRootSet({ version: 1, k: 2, roots: [A.publicKey, B.publicKey, C.publicKey] });
const set2 = encodeRootSet({ version: 2, k: 2, roots: [B.publicKey, C.publicKey, D.publicKey] });
const st = (rootSetVersion: number, sequence: number, reason: 'baseline' | 'drill' | 'restore', sig: number[]) =>
  encodeRevocation({ rootSetVersion, sequence, issuedAtMs: 1_800_000_000_000 + sequence, reason, kem: [], sig, aead: [] });
const base = st(1, 1, 'baseline', []);
const baseFeed = encodeFeed({ statement: base, signatures: [signRevocation(A, base), signRevocation(B, base)], rootUpdates: [] });
const drill = st(1, 2, 'drill', [uv.SigSuite.MLDSA65_ED25519]);
const drillFeed = encodeFeed({ statement: drill, signatures: [signRevocation(B, drill), signRevocation(C, drill)], rootUpdates: [] });

test('feed: canonical bytes only', () => {
  const f = parseFeed(baseFeed);
  assert.deepEqual(encodeFeed(f), baseFeed);
  const t = baseFeed.toString();
  assert.throws(() => parseFeed(Buffer.from(t.replace('{"format"', '{ "format"'))), /feed: not canonical/);
  assert.throws(() => parseFeed(Buffer.from(t.replace('"rootUpdates":[]', '"rootUpdates":[],"x":1'))), /feed: keys/);
  assert.throws(() => parseFeed(Buffer.from(t.replace(/"statement":"7b/, '"statement":"7B'))), /lowercase hex/);
  assert.throws(() => parseFeed(Buffer.from('[]')), /feed: not an object/);
});

test('feed: a fresh install takes the shipped statement; then newer is accepted, the same is unchanged, older is a rollback', () => {
  const r0 = pullFeed(baseFeed, set1, undefined);
  assert.equal(r0.status, 'accepted');
  const r1 = pullFeed(drillFeed, set1, r0.state.statement);
  assert.equal(r1.status, 'accepted');
  assert.deepEqual(r1.revocation.sig, [uv.SigSuite.MLDSA65_ED25519]);
  assert.equal(pullFeed(drillFeed, set1, r1.state.statement).status, 'unchanged');
  let exit = 0;
  try { pullFeed(baseFeed, set1, r1.state.statement); } catch (e) { exit = pullExit(e); }
  assert.equal(exit, 6, 'an older feed served by a mirror is a rollback');
});

test('feed: root-set updates travel in the feed; a forged update or an outsider signature is refused', () => {
  const restore = st(2, 3, 'restore', [uv.SigSuite.MLDSA65_ED25519]);
  const sR = [signRevocation(B, restore), signRevocation(D, restore)];
  const good = encodeFeed({ statement: restore, signatures: sR, rootUpdates: [signRootSetUpdate(set2, [A, B])] });
  assert.equal(pullFeed(good, set1, drill).status, 'accepted');
  const forgedSet = encodeRootSet({ version: 2, k: 1, roots: [D.publicKey] });
  const forged = encodeFeed({ statement: restore, signatures: [signRevocation(D, restore)], rootUpdates: [signRootSetUpdate(forgedSet, [D])] });
  let exit = 0;
  try { pullFeed(forged, set1, drill); } catch (e) { exit = pullExit(e); }
  assert.equal(exit, 12, 'forged root set');
  const outsider = encodeFeed({ statement: drill, signatures: [signRevocation(D, drill), signRevocation(A, drill)], rootUpdates: [] });
  exit = 0;
  try { pullFeed(outsider, set1, base); } catch (e) { exit = pullExit(e); }
  assert.equal(exit, 12, 'outsider root');
});

test('feed CLI: pack, pull (accepted, unchanged), http off loopback refused, stored state kept on error', async () => {
  const d = mkdtempSync(join(tmpdir(), 'uvpq-feed-'));
  try {
    const w = (n: string, b: Uint8Array) => { const p = join(d, n); writeFileSync(p, b); return p; };
    const roots = w('roots.json', set1);
    const s = w('drill.json', drill);
    const sigB = w('b.sig', signRevocation(B, drill));
    const sigC = w('c.sig', signRevocation(C, drill));
    assert.equal(await main(['pack', '--statement', s, '--sig', sigB, '--sig', sigC, '--out', join(d, 'feed.json')]), 0);
    // Signatures are randomized (hedged signing), so compare the statement and the count, not the bytes (a byte
    // diff of two ~60 KB buffers also makes node:assert hang).
    const packed = parseFeed(readFileSync(join(d, 'feed.json')));
    assert.ok(packed.statement.equals(drill) && packed.signatures.length === 2 && packed.rootUpdates.length === 0);
    const state = w('accepted.json', base);
    assert.equal(await main(['pull', '--feed', join(d, 'feed.json'), '--roots', roots, '--state', state]), 0);
    assert.deepEqual(readFileSync(state), drill);
    assert.equal(await main(['pull', '--feed', join(d, 'feed.json'), '--roots', roots, '--state', state]), 8);
    w('old.json', baseFeed);
    assert.equal(await main(['pull', '--feed', join(d, 'old.json'), '--roots', roots, '--state', state]), 6);
    assert.deepEqual(readFileSync(state), drill, 'state kept after a refused feed');
    assert.equal(await main(['pull', '--feed', join(d, 'missing.json'), '--roots', roots, '--state', state]), 1);
    await assert.rejects(fetchFeed('http://example.invalid/feed.json'), /http is only allowed on loopback/);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
