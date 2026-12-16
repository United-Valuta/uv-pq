// node --test wasm/test.mjs   (after: cd rust && cargo build --release --target wasm32-unknown-unknown -p uvpq-ffi)
// WASM build of the Rust core vs the vectors and vs the TS reference core, in one process.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { UvPqWasm, SigSuite, KemSuite } from './uvpq-wasm.mjs';
import * as ts from '../ts/src/index.ts';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const wasmPath = process.env.UVPQ_WASM ?? here('../rust/target/wasm32-unknown-unknown/release/uvpq_ffi.wasm');
const uv = await UvPqWasm.load(readFileSync(wasmPath));
const V = JSON.parse(readFileSync(here('../vectors/uvpq-v1-vectors.json'), 'utf8'));
const hx = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const eq = (a, b) => Buffer.from(a).equals(Buffer.from(b));
const msg = new TextEncoder().encode('UV-PQ in the browser');

test('honest version string, single import', () => {
  assert.match(uv.version, /not yet externally audited/);
  // The version comes from the crate manifest, so a release bump cannot leave this test behind (was hard-coded preview.9).
  const ffiVersion = readFileSync(fileURLToPath(new URL('../rust/uvpq-ffi/Cargo.toml', import.meta.url)), 'utf8').match(/^version = "([^"]+)"/m)[1];
  assert.ok(uv.version.includes(`uvpq-ffi ${ffiVersion} `), uv.version);
});

test('UV-PQ v1 vectors (made by TS) open and verify in WASM', () => {
  for (const [name, k] of Object.entries(V.keys)) {
    assert.ok(eq(uv.publicKey(hx(k.secret_object)), hx(k.public_object)), name);
    assert.ok(eq(uv.keyId(hx(k.public_object)), hx(k.kid)), name);
  }
  for (const s of V.signatures) {
    assert.equal(uv.verify(hx(V.keys[s.signer].public_object), s.verify_context ?? s.context, hx(s.message), hx(s.object)), s.expect);
  }
  for (const e of V.envelopes) {
    const r = uv.open(hx(e.object), e.context, [hx(V.keys[e.open_with].secret_object)],
      { signers: [hx(V.keys.signer_mldsa65_ed25519.public_object)], requireSignature: 'signer' in e, allowV1: true });
    if (e.object.slice(8, 10) === '01') // a v1 envelope is refused unless asked (v2 opens either way)
      assert.throws(() => uv.open(hx(e.object), e.context, [hx(V.keys[e.open_with].secret_object)],
        { signers: [hx(V.keys.signer_mldsa65_ed25519.public_object)], requireSignature: 'signer' in e }), { code: 'VERSION' });
    assert.ok(eq(r.plaintext, hx(e.plaintext)), e.name);
    assert.throws(() => uv.open(hx(e.object), 'uv-test/wrong', [hx(V.keys[e.open_with].secret_object)]), { code: 'CONTEXT' });
  }
});

test('WASM <-> TS interop: envelopes, signatures, protected keys (all suites)', () => {
  const tsKem = ts.generateKemKey();
  const wKem = uv.generateKemKey();
  const tsKemPub = ts.encodePublicKey(tsKem.publicKey);
  const wKemPubTs = ts.decodePublicKey(wKem.public, ts.Kind.KemPublicKey);
  const wKemSecTs = ts.decodeSecretKey(wKem.secret, ts.Kind.KemSecretKey);
  const big = Uint8Array.from({ length: 150_000 }, (_, i) => (i * 7 + 3) & 0xff);
  for (const suite of Object.values(SigSuite)) {
    const w = uv.generateSigKey(suite);
    const wPubTs = ts.decodePublicKey(w.public, ts.Kind.SigPublicKey);
    // WASM seals (signed, two recipients) -> TS opens
    const env = uv.seal(big, 'uv-web/file', [tsKemPub, wKem.public], w.secret);
    const r = ts.open(env, { context: 'uv-web/file', keys: [tsKem], signers: [wPubTs], requireSignature: true });
    assert.ok(eq(r.plaintext, big), `TS opens WASM envelope 0x${suite.toString(16)}`);
    // TS seals (signed by a TS key) -> WASM opens
    const tsSig = ts.generateSigKey(suite);
    const env2 = ts.seal(msg, { context: 'uv-web/msg', recipients: [wKemPubTs], signer: tsSig });
    const r2 = uv.open(env2, 'uv-web/msg', [wKem.secret], { signers: [ts.encodePublicKey(tsSig.publicKey)], requireSignature: true });
    assert.ok(eq(r2.plaintext, msg));
    assert.ok(eq(r2.signerKid, tsSig.publicKey.kid));
    // signatures both ways
    assert.ok(ts.verify(wPubTs, 'uv-web/sig', msg, uv.sign(w.secret, 'uv-web/sig', msg)));
    assert.ok(uv.verify(ts.encodePublicKey(tsSig.publicKey), 'uv-web/sig', msg, ts.sign(tsSig, 'uv-web/sig', msg)));
    // verifyMany: WASM over WASM- and TS-made signatures, compared with TS verifyMany
    const items = [[w.public, uv.sign(w.secret, 'uvn/vote/web', msg)], [ts.encodePublicKey(tsSig.publicKey), ts.sign(tsSig, 'uvn/vote/web', msg)], [w.public, new Uint8Array(3)]];
    assert.deepEqual(uv.verifyMany('uvn/vote/web', msg, items), [true, true, false]);
    assert.deepEqual(ts.verifyMany('uvn/vote/web', msg, [[wPubTs, items[0][1]], [tsSig.publicKey, items[1][1]]]), [true, true]);
    // rewrap in WASM, open in TS
    const moved = uv.rewrap(env, [wKem.secret], { removeKids: [uv.keyId(wKem.public)] });
    assert.ok(eq(ts.open(moved, { context: 'uv-web/file', keys: [tsKem], signers: [wPubTs] }).plaintext, big));
    assert.throws(() => uv.open(moved, 'uv-web/file', [wKem.secret], { signers: [w.public] }), { code: 'NO_KEY' });
  }
  // protected keys both ways
  const kek = new Uint8Array(32).fill(5);
  assert.ok(eq(ts.encodeSecretKey(ts.unprotectSecretKey(uv.protectWithKek(wKem.secret, kek, 'web'), { kek }, ts.Kind.KemSecretKey).key), wKem.secret));
  assert.ok(eq(uv.unprotectWithKek(ts.protectSecretKey(wKemSecTs, { kek }), kek), wKem.secret));
  const argon2 = { memoryKiB: 19 * 1024, passes: 2, parallelism: 1 };
  const blob = uv.protectWithPassphrase(wKem.secret, 'correct horse battery staple', argon2);
  assert.ok(eq(ts.encodeSecretKey(ts.unprotectSecretKey(blob, { passphrase: 'correct horse battery staple' }, ts.Kind.KemSecretKey).key), wKem.secret));
  assert.throws(() => uv.unprotectWithPassphrase(blob, 'wrong'), { code: 'AUTH' });
});

test('KEM suite 0x0002 (MLKEM1024-P384): WASM <-> TS both ways', () => {
  const w = uv.generateKemKey(KemSuite.MLKEM1024_P384);
  const wPubTs = ts.decodePublicKey(w.public, ts.Kind.KemPublicKey);
  assert.equal(wPubTs.suite, 0x0002);
  assert.equal(wPubTs.key.length, 1665);
  const t = ts.generateKemKey(ts.KemSuite.MLKEM1024_P384);
  const env = uv.seal(msg, 'uv-web/backup', [w.public, ts.encodePublicKey(t.publicKey)]);
  assert.ok(eq(ts.open(env, { context: 'uv-web/backup', keys: [t] }).plaintext, msg), 'TS opens WASM 0x0002 envelope');
  const env2 = ts.seal(msg, { context: 'uv-web/backup', recipients: [wPubTs] });
  assert.ok(eq(uv.open(env2, 'uv-web/backup', [w.secret]).plaintext, msg), 'WASM opens TS 0x0002 envelope');
  assert.ok(eq(uv.publicKey(ts.encodeSecretKey(t)), ts.encodePublicKey(t.publicKey)), 'WASM rebuilds TS 0x0002 public key');
  assert.throws(() => uv.generateKemKey(0x00ff), { code: 'SUITE' });
});

test('raw KEM: X-Wing draft-11 + HPKE-PQ-05 vectors, roundtrip vs TS, implicit rejection, refusals', () => {
  const xw = JSON.parse(readFileSync(here('../vectors/xwing-draft11-vector1.json'), 'utf8'));
  assert.ok(eq(uv.kemPublicFromSeed(KemSuite.XWING, hx(xw.sk)), hx(xw.pk)));
  assert.ok(eq(uv.kemDecapsulate(KemSuite.XWING, hx(xw.sk), hx(xw.ct)), hx(xw.ss)));
  const hp = JSON.parse(readFileSync(here('../vectors/hpke-pq-05-kem-vectors.json'), 'utf8'));
  for (const v of hp.vectors) {
    assert.ok(eq(uv.kemPublicFromSeed(v.uvpq_kem_suite, hx(v.seed)), hx(v.public_key)), `pk HPKE ${v.hpke_kem_id}`);
    assert.ok(eq(uv.kemDecapsulate(v.uvpq_kem_suite, hx(v.seed), hx(v.ciphertext)), hx(v.shared_secret)), `ss HPKE ${v.hpke_kem_id}`);
  }
  const tsDecaps = { 1: ts.xwingDecapsulate, 2: ts.mlkem1024p384Decapsulate };
  for (const suite of [KemSuite.XWING, KemSuite.MLKEM1024_P384]) {
    const k = uv.kemGenerateRaw(suite);
    assert.equal(k.seed.length, 32);
    const { ciphertext, sharedSecret } = uv.kemEncapsulate(suite, k.public);
    assert.ok(eq(uv.kemDecapsulate(suite, k.seed, ciphertext), sharedSecret));
    if (tsDecaps[suite]) assert.ok(eq(tsDecaps[suite](Buffer.from(ciphertext), Buffer.from(k.seed)), sharedSecret), `TS decapsulates WASM ct ${suite}`);
    const bad = Uint8Array.from(ciphertext); bad[0] ^= 1;
    assert.ok(!eq(uv.kemDecapsulate(suite, k.seed, bad), sharedSecret));
  }
  assert.throws(() => uv.kemGenerateRaw(0x0101), { code: 'SUITE' });
  assert.throws(() => uv.kemPublicFromSeed(KemSuite.XWING, new Uint8Array(31)), { code: 'KEY' });
  assert.throws(() => uv.kemEncapsulate(KemSuite.XWING, new Uint8Array(1215)), { code: 'KEM' });
});

test('failure paths keep the instance usable (no leaked state)', () => {
  const k = uv.generateKemKey();
  for (let i = 0; i < 50; i++) {
    assert.throws(() => uv.open(new Uint8Array([1, 2, 3]), 'x', [k.secret]), { code: 'DECODE' });
    assert.throws(() => uv.verify(new Uint8Array(5), 'x', msg, msg), UvPqWasmErrorLike);
  }
  const e = uv.seal(msg, 'uv-web/after', [k.public]);
  assert.ok(eq(uv.open(e, 'uv-web/after', [k.secret]).plaintext, msg));
});

function UvPqWasmErrorLike(e) {
  return typeof e?.code === 'string' && e.status < 0;
}
