// ML-DSA passkeys (RFC 9964 COSE_Key + WebAuthn assertion check): positive path for all three parameter sets and
// every refusal the verifier promises.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as nc from 'node:crypto';
import { coseKeyMlDsa, parseCoseKeyMlDsa, verifyAssertionMlDsa, MLDSA_COSE, type MlDsaName } from '../src/webauthn.ts';
import { UvPqError } from '../src/encoding.ts';

const isCode = (c: string) => (e: unknown) => e instanceof UvPqError && e.code === c;
const rawPub = (k: nc.KeyObject, n: number) => { const d = k.export({ format: 'der', type: 'spki' }); return d.subarray(d.length - n); };

function ceremony(name: MlDsaName, o: { flags?: number; count?: number; type?: string } = {}) {
  const { publicKey, privateKey } = nc.generateKeyPairSync(name.toLowerCase() as 'ml-dsa-65');
  const cose = coseKeyMlDsa(name, rawPub(publicKey, MLDSA_COSE[name].pub));
  const challenge = nc.randomBytes(32);
  const ad = Buffer.alloc(37);
  nc.createHash('sha256').update('unitedvaluta.com').digest().copy(ad, 0);
  ad[32] = o.flags ?? 0x05; ad.writeUInt32BE(o.count ?? 7, 33);
  const cdj = Buffer.from(JSON.stringify({ type: o.type ?? 'webauthn.get', challenge: challenge.toString('base64url'), origin: 'https://unitedvaluta.com' }));
  const sig = nc.sign(null, Buffer.concat([ad, nc.createHash('sha256').update(cdj).digest()]), privateKey);
  const exp = { challenge, origin: 'https://unitedvaluta.com', rpId: 'unitedvaluta.com' };
  return { cose, ad, cdj, sig, exp };
}

for (const name of Object.keys(MLDSA_COSE) as MlDsaName[]) {
  test(`${name}: COSE_Key round trip and a valid assertion verifies`, () => {
    const c = ceremony(name);
    assert.equal(parseCoseKeyMlDsa(c.cose).name, name);
    assert.deepEqual(verifyAssertionMlDsa(c.cose, c.ad, c.cdj, c.sig, { ...c.exp, previousSignCount: 6 }), { signCount: 7 });
  });
}

test('COSE_Key header bytes match RFC 9964 (kty 7, alg -49, pub -1)', () => {
  const c = ceremony('ML-DSA-65');
  assert.equal(c.cose.subarray(0, 8).toString('hex'), 'a301070338302059'); // map(3) 1:7 3:-49 -1:bstr(2-byte length)
});

test('refusals', () => {
  const c = ceremony('ML-DSA-65');
  const v = (o: Partial<Parameters<typeof verifyAssertionMlDsa>[4]> = {}, ad = c.ad, cdj = c.cdj, sig = c.sig, cose = c.cose) =>
    () => verifyAssertionMlDsa(cose, ad, cdj, sig, { ...c.exp, ...o });
  assert.throws(v({ challenge: nc.randomBytes(32) }), isCode('POLICY'));
  assert.throws(v({ origin: 'https://evil.example' }), isCode('POLICY'));
  assert.throws(v({ rpId: 'evil.example' }), isCode('POLICY'));
  assert.throws(v({ requireUserVerification: true }, ceremony('ML-DSA-65', { flags: 0x01 }).ad), isCode('POLICY'));
  assert.throws(v({ previousSignCount: 7 }), isCode('POLICY'));
  const bad = Buffer.from(c.sig); bad[10] ^= 1;
  assert.throws(v({}, c.ad, c.cdj, bad), isCode('AUTH'));
  const ad2 = Buffer.from(c.ad); ad2[36] ^= 1; // counter change breaks the signature
  assert.throws(v({}, ad2), isCode('AUTH'));
  const noUp = ceremony('ML-DSA-65', { flags: 0x04 });
  assert.throws(() => verifyAssertionMlDsa(noUp.cose, noUp.ad, noUp.cdj, noUp.sig, noUp.exp), isCode('POLICY'));
  const create = ceremony('ML-DSA-65', { type: 'webauthn.create' });
  assert.throws(() => verifyAssertionMlDsa(create.cose, create.ad, create.cdj, create.sig, create.exp), isCode('POLICY'));
  const other = ceremony('ML-DSA-65'); // a valid signature by another credential
  assert.throws(v({}, c.ad, c.cdj, c.sig, other.cose), isCode('AUTH'));
});

test('COSE_Key strict parsing', () => {
  const c = ceremony('ML-DSA-44');
  assert.throws(() => parseCoseKeyMlDsa(Buffer.concat([c.cose, Buffer.from([0])])), isCode('DECODE'));
  const wrongAlg = Buffer.from(c.cose); wrongAlg[4] = 0x26; // alg -7 (ES256)
  assert.throws(() => parseCoseKeyMlDsa(wrongAlg), isCode('SUITE'));
  const wrongKty = Buffer.from(c.cose); wrongKty[2] = 0x01; // OKP
  assert.throws(() => parseCoseKeyMlDsa(wrongKty), isCode('DECODE'));
  assert.throws(() => coseKeyMlDsa('ML-DSA-44', Buffer.alloc(1952)), isCode('KEY'));
  const short = Buffer.concat([c.cose.subarray(0, 7), Buffer.from([0x59, 0x05, 0x1f]), c.cose.subarray(10, -1)]); // 1311-byte key
  assert.throws(() => parseCoseKeyMlDsa(short), isCode('KEY'));
});
