// Key commitment (envelope v2, SPEC §6.1) — regression for attack-lab F-01.
// v1 (legacy, documented): one envelope can open to different plaintexts for different recipients.
// v2: every recipient gets the same plaintext or an error.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { equivocatingEnvelope } from './keycommit-attack.ts';

const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return (e as uv.UvPqError).code;
  }
  return 'NO_ERROR';
};
const MSG_A = '[to all] approve payout of 100 to Carol #';
const MSG_B = '[to all] approve payout of 9000 to Mallory #';

test('F-01 reproduced on v1 (legacy, not key-committing): one envelope, two different plaintexts', () => {
  const alice = uv.generateKemKey();
  const bob = uv.generateKemKey(uv.KemSuite.MLKEM1024_P384);
  const atk = equivocatingEnvelope(1, 'uvchat/group', alice.publicKey, bob.publicKey, MSG_A, MSG_B);
  const a = uv.open(atk.envelope, { context: 'uvchat/group', keys: [alice], allowV1: true });
  const b = uv.open(atk.envelope, { context: 'uvchat/group', keys: [bob], allowV1: true });
  assert.equal(a.version, 1);
  assert.ok(!a.plaintext.equals(b.plaintext), 'v1 equivocates (known, documented weakness)');
  assert.ok(a.plaintext.includes(Buffer.from('payout of 100 to Carol')));
  assert.ok(b.plaintext.includes(Buffer.from('payout of 9000 to Mallory')));
});

test('F-01 refused on v2: the recipient whose DEK does not match the commitment gets AUTH, never another plaintext', () => {
  for (const suiteB of [uv.KemSuite.XWING, uv.KemSuite.MLKEM1024_P384]) {
    const alice = uv.generateKemKey();
    const bob = uv.generateKemKey(suiteB);
    const atk = equivocatingEnvelope(2, 'uvchat/group', alice.publicKey, bob.publicKey, MSG_A, MSG_B);
    // The forged record really is valid under both payload keys (the attack itself works) ...
    assert.ok(!atk.plaintextA.equals(atk.plaintextB));
    // ... but only the committed DEK is accepted.
    const a = uv.open(atk.envelope, { context: 'uvchat/group', keys: [alice] });
    assert.equal(a.version, 2);
    assert.ok(a.plaintext.equals(atk.plaintextA));
    assert.equal(code(() => uv.open(atk.envelope, { context: 'uvchat/group', keys: [bob] })), 'AUTH');
    // rewrap applies the same rule: Bob cannot migrate the envelope with his (uncommitted) DEK.
    const carol = uv.generateKemKey();
    assert.equal(code(() => uv.rewrap(atk.envelope, { using: [bob], add: [carol.publicKey] })), 'AUTH');
    const moved = uv.rewrap(atk.envelope, { using: [alice], add: [carol.publicKey] });
    assert.ok(uv.open(moved, { context: 'uvchat/group', keys: [carol] }).plaintext.equals(atk.plaintextA));
  }
});

test('v2: the commitment is in the core (bound into every stanza and the payload key) and in the signed coreHash', () => {
  const alice = uv.generateKemKey();
  const s = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  for (const signer of [undefined, s]) {
    const env = uv.seal(Buffer.from('same for everyone'), { context: 'uv-mail/body', recipients: [alice.publicKey], signer });
    assert.equal(env[4], 2);
    assert.equal(uv.envelopeVersion(env), 2);
    const commitAt = 8 + 2 + 1 + 'uv-mail/body'.length + 32;
    for (const off of [commitAt, commitAt + 31]) {
      const t = Buffer.from(env);
      t[off] ^= 0x01;
      // a changed commitment changes coreHash, so every stanza fails to unwrap
      assert.equal(code(() => uv.open(t, { context: 'uv-mail/body', keys: [alice], signers: signer ? [s.publicKey] : [] })), 'NO_KEY');
    }
  }
});

test('v2 is the default; v1 can still be written explicitly (deprecated) and both stay readable', () => {
  const a = uv.generateKemKey();
  const v2 = uv.seal(Buffer.from('x'), { context: 'c', recipients: [a.publicKey] });
  const v1 = uv.seal(Buffer.from('x'), { context: 'c', recipients: [a.publicKey], version: 1 });
  assert.equal(v2.length - v1.length, 32, 'v2 overhead = one 32-byte commitment per envelope');
  assert.equal(uv.open(v1, { context: 'c', keys: [a], allowV1: true }).version, 1);
  assert.equal(uv.open(v2, { context: 'c', keys: [a] }).version, 2);
  assert.equal(code(() => uv.seal(Buffer.from('x'), { context: 'c', recipients: [a.publicKey], version: 3 as 2 })), 'ENCODE');
  // rewrap keeps the version
  const b = uv.generateKemKey();
  assert.equal(uv.rewrap(v1, { using: [a], add: [b.publicKey] })[4], 1);
  assert.equal(uv.rewrap(v2, { using: [a], add: [b.publicKey] })[4], 2);
});

test('key-commitment vectors (vectors/uvpq-keycommit-vectors.json): v1 equivocates, v2 refuses', () => {
  const V = JSON.parse(readFileSync(new URL('../../vectors/uvpq-keycommit-vectors.json', import.meta.url), 'utf8'));
  const K = JSON.parse(readFileSync(new URL('../../vectors/uvpq-v1-vectors.json', import.meta.url), 'utf8')).keys;
  const key = (n: string) => uv.decodeSecretKey(Buffer.from(K[n].secret_object, 'hex'), uv.Kind.KemSecretKey);
  let n = 0;
  for (const c of V.cases) {
    for (const o of c.opens) {
      const r = code(() => uv.open(Buffer.from(c.object, 'hex'), { context: c.context, keys: [key(o.key)], allowV1: true }));
      if (o.plaintext !== undefined) {
        assert.equal(r, 'NO_ERROR', `${c.name}/${o.key}`);
        assert.equal(uv.open(Buffer.from(c.object, 'hex'), { context: c.context, keys: [key(o.key)], allowV1: true }).plaintext.toString('hex'), o.plaintext, `${c.name}/${o.key}`);
      } else {
        assert.equal(r, o.error, `${c.name}/${o.key}`);
      }
      n++;
    }
  }
  assert.ok(n >= 6);
});

test('red team U1: v1 (not key-committing) is refused by default; allowV1 is an explicit opt-in', () => {
  const alice = uv.generateKemKey();
  const bob = uv.generateKemKey(uv.KemSuite.MLKEM1024_P384);
  const atk = equivocatingEnvelope(1, 'uvchat/group', alice.publicKey, bob.publicKey, MSG_A, MSG_B);
  assert.equal(code(() => uv.open(atk.envelope, { context: 'uvchat/group', keys: [alice] })), 'VERSION');
  assert.equal(code(() => uv.open(atk.envelope, { context: 'uvchat/group', keys: [alice], allowV1: false })), 'VERSION');
  assert.equal(uv.open(atk.envelope, { context: 'uvchat/group', keys: [alice], allowV1: true }).version, 1);
});
