// UV-PQ keys under a company KMS (src/kms.ts, KMS_INTEGRATION.md). The KMS services are replaced by in-process
// stand-ins that implement the same request shapes (AES-256-GCM with the AAD where the service supports AAD);
// nothing here contacts a real KMS.
import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import {
  Kind, KemSuite, SigSuite, UvPqError, awsKms, azureKeyVault, gcpKms, generateKemKey, generateSigKey, kmsContainerInfo, kmsProtectSecretKey,
  kmsRewrapSecretKey, kmsUnprotectSecretKey, open, seal, sign, vaultTransit, verify,
} from '../src/index.ts';
import type { KmsWrap } from '../src/index.ts';

const code = (c: string) => (e: unknown) => e instanceof UvPqError && e.code === c;

/** A symmetric KMS key: AES-256-GCM, nonce || ct || tag, AAD bound when given. */
function aesKey() {
  const k = randomBytes(32);
  return {
    enc(pt: Uint8Array, aad?: Uint8Array) { const n = randomBytes(12); const c = createCipheriv('aes-256-gcm', k, n); if (aad) c.setAAD(aad); return Buffer.concat([n, c.update(pt), c.final(), c.getAuthTag()]); },
    dec(b: Uint8Array, aad?: Uint8Array) { const B = Buffer.from(b); const d = createDecipheriv('aes-256-gcm', k, B.subarray(0, 12)); if (aad) d.setAAD(aad); d.setAuthTag(B.subarray(B.length - 16)); return Buffer.concat([d.update(B.subarray(12, B.length - 16)), d.final()]); },
  };
}

function fakeKms(provider = 'test-kms', keyRef = 'key-1'): KmsWrap & { calls: number } {
  const k = aesKey();
  const self = { provider, keyRef, symmetric256: true as const, calls: 0,
    async wrap(kek: Uint8Array, aad: Uint8Array) { self.calls++; return k.enc(kek, aad); },
    async unwrap(w: Uint8Array, aad: Uint8Array) { self.calls++; return k.dec(w, aad); } };
  return self;
}

test('KEM and signing keys round-trip through a KMS and still work', async () => {
  const kms = fakeKms();
  const kem = generateKemKey(KemSuite.MLKEM1024_P384);
  const sig = generateSigKey(SigSuite.MLDSA87_ED25519);
  const ck = await kmsProtectSecretKey(kem, kms, 'mail-store-2026');
  const cs = await kmsProtectSecretKey(sig, kms, 'release-signing');
  assert.equal(kms.calls, 4); // wrap + check-unwrap per key
  assert.deepEqual({ ...kmsContainerInfo(ck), kid: kmsContainerInfo(ck).kid.toString('hex') }, { kind: Kind.KemSecretKey, kid: kem.publicKey.kid.toString('hex'), provider: 'test-kms', keyRef: 'key-1', label: 'mail-store-2026' });
  const { key: kem2, label } = await kmsUnprotectSecretKey(ck, kms, Kind.KemSecretKey);
  assert.equal(label, 'mail-store-2026');
  const env = seal(Buffer.from('hello'), { context: 'uv-kms/test', recipients: [kem.publicKey] });
  assert.equal(open(env, { context: 'uv-kms/test', keys: [kem2] }).plaintext.toString(), 'hello');
  const { key: sig2 } = await kmsUnprotectSecretKey(cs, kms, Kind.SigSecretKey);
  assert.equal(verify(sig.publicKey, 'uv-kms/test', Buffer.from('m'), sign(sig2, 'uv-kms/test', Buffer.from('m'))), true);
  // the clear container does not contain the secret key bytes
  assert.equal(Buffer.from(ck).includes(kem.key.subarray(12, 44)), false);
});

test('fails closed: other KMS key, wrong kind, refusing KMS, wrong size, tampering, swapped parts', async () => {
  const kms = fakeKms();
  const a = generateKemKey(KemSuite.XWING), b = generateKemKey(KemSuite.XWING);
  const ca = await kmsProtectSecretKey(a, kms, 'a');
  const cb = await kmsProtectSecretKey(b, kms, 'b');
  await assert.rejects(kmsUnprotectSecretKey(ca, fakeKms('test-kms', 'key-2'), Kind.KemSecretKey), code('KEY'));
  await assert.rejects(kmsUnprotectSecretKey(ca, { ...fakeKms(), keyRef: 'key-1' }, Kind.KemSecretKey), code('KEY')); // same name, different key material
  await assert.rejects(kmsUnprotectSecretKey(ca, kms, Kind.SigSecretKey), code('KEY'));
  await assert.rejects(kmsUnprotectSecretKey(ca, { ...kms, unwrap: async () => { throw new Error('AccessDenied arn:aws:iam::123:role/x'); } }, Kind.KemSecretKey), (e: unknown) => e instanceof UvPqError && e.code === 'KEY' && !e.message.includes('arn'));
  await assert.rejects(kmsUnprotectSecretKey(ca, { ...kms, unwrap: async () => Buffer.alloc(31) }, Kind.KemSecretKey), code('KEY'));
  await assert.rejects(kmsProtectSecretKey(a, { ...kms, unwrap: async () => Buffer.alloc(32) }), code('KEY')); // KMS that cannot give the key back
  await assert.rejects(kmsProtectSecretKey(a, { ...kms, symmetric256: false } as unknown as KmsWrap), code('KEY'));
  // every byte of the container matters
  for (const i of [0, 9, 30, ca.length - 1]) {
    const t = Buffer.from(ca); t[i]! ^= 1;
    await assert.rejects(kmsUnprotectSecretKey(t, kms, Kind.KemSecretKey));
  }
  // header of one container with the wrapped KEK + blob of another: refused
  const ia = kmsContainerInfo(ca);
  const hdrLen = 8 + 1 + 16 + 1 + ia.provider.length + 2 + ia.keyRef.length + 2 + ia.label.length;
  const spliced = Buffer.concat([ca.subarray(0, hdrLen), cb.subarray(hdrLen)]);
  await assert.rejects(kmsUnprotectSecretKey(spliced, kms, Kind.KemSecretKey));
  // a provider without AAD (Vault, Azure) is still bound by the post-unwrap check
  const noAad = (() => { const k = aesKey(); return { provider: 'p', keyRef: 'r', symmetric256: true as const, wrap: async (x: Uint8Array) => k.enc(x), unwrap: async (x: Uint8Array) => k.dec(x) }; })();
  const na = await kmsProtectSecretKey(a, noAad, 'a'), nb = await kmsProtectSecretKey(b, noAad, 'a');
  const h = 8 + 1 + 16 + 1 + 1 + 2 + 1 + 2 + 1; // header length for provider 'p', keyRef 'r', label 'a'
  await assert.rejects(kmsUnprotectSecretKey(Buffer.concat([na.subarray(0, h), nb.subarray(h)]), noAad, Kind.KemSecretKey), code('AUTH'));
  assert.ok((await kmsUnprotectSecretKey(na, noAad, Kind.KemSecretKey)).key.publicKey.kid.equals(a.publicKey.kid));
});

test('KMS key rotation: rewrap to a new KMS key; the old one no longer applies', async () => {
  const oldKms = fakeKms('test-kms', 'key-2025'), newKms = fakeKms('test-kms', 'key-2026');
  const k = generateKemKey(KemSuite.XWING);
  const c1 = await kmsProtectSecretKey(k, oldKms, 'svc');
  const c2 = await kmsRewrapSecretKey(c1, oldKms, newKms, Kind.KemSecretKey);
  assert.equal(kmsContainerInfo(c2).keyRef, 'key-2026');
  assert.ok((await kmsUnprotectSecretKey(c2, newKms, Kind.KemSecretKey)).key.publicKey.kid.equals(k.publicKey.kid));
  await assert.rejects(kmsUnprotectSecretKey(c2, oldKms, Kind.KemSecretKey), code('KEY'));
});

test('AWS KMS adapter: Encrypt/Decrypt commands with the header as encryption context', async () => {
  const k = aesKey();
  class EncryptCommand { input: { KeyId: string; Plaintext: Uint8Array; EncryptionContext: Record<string, string>; EncryptionAlgorithm: string }; constructor(i: EncryptCommand['input']) { this.input = i; } }
  class DecryptCommand { input: { KeyId: string; CiphertextBlob: Uint8Array; EncryptionContext: Record<string, string>; EncryptionAlgorithm: string }; constructor(i: DecryptCommand['input']) { this.input = i; } }
  const seen: string[] = [];
  const client = { async send(cmd: unknown) {
    if (cmd instanceof EncryptCommand) { seen.push(`enc ${cmd.input.KeyId} ${cmd.input.EncryptionAlgorithm}`); return { CiphertextBlob: k.enc(cmd.input.Plaintext, Buffer.from(JSON.stringify(cmd.input.EncryptionContext))) }; }
    if (cmd instanceof DecryptCommand) { seen.push(`dec ${cmd.input.KeyId}`); return { Plaintext: k.dec(cmd.input.CiphertextBlob, Buffer.from(JSON.stringify(cmd.input.EncryptionContext))) }; }
    throw new Error('unexpected');
  } };
  const kms = awsKms({ client, keyId: 'arn:aws:kms:eu-central-1:000000000000:key/test', EncryptCommand, DecryptCommand });
  const key = generateSigKey(SigSuite.MLDSA65_ED25519);
  const c = await kmsProtectSecretKey(key, kms, 'api-tokens');
  assert.ok((await kmsUnprotectSecretKey(c, kms, Kind.SigSecretKey)).key.publicKey.kid.equals(key.publicKey.kid));
  assert.deepEqual(seen.slice(0, 2), ['enc arn:aws:kms:eu-central-1:000000000000:key/test SYMMETRIC_DEFAULT', 'dec arn:aws:kms:eu-central-1:000000000000:key/test']);
});

test('Google Cloud KMS adapter: encrypt/decrypt with additionalAuthenticatedData', async () => {
  const k = aesKey();
  const client = {
    async encrypt(r: unknown) { const q = r as { plaintext: Buffer; additionalAuthenticatedData: Buffer }; return [{ ciphertext: k.enc(q.plaintext, q.additionalAuthenticatedData) }]; },
    async decrypt(r: unknown) { const q = r as { ciphertext: Buffer; additionalAuthenticatedData: Buffer }; return [{ plaintext: k.dec(q.ciphertext, q.additionalAuthenticatedData) }]; },
  };
  const kms = gcpKms({ client, name: 'projects/p/locations/europe-west4/keyRings/r/cryptoKeys/k' });
  const key = generateKemKey(KemSuite.XWING);
  const c = await kmsProtectSecretKey(key, kms);
  assert.ok((await kmsUnprotectSecretKey(c, kms, Kind.KemSecretKey)).key.publicKey.kid.equals(key.publicKey.kid));
});

test('Vault transit adapter: HTTP calls, token header, errors become KEY', async () => {
  const k = aesKey();
  const urls: string[] = [];
  let fail = false;
  const fetchFake = (async (url: string, init: { headers: Record<string, string>; body: string }) => {
    urls.push(url);
    assert.equal(init.headers['X-Vault-Token'], 'test-token');
    if (fail) return { ok: false, status: 403, json: async () => ({}) };
    const body = JSON.parse(init.body) as { plaintext?: string; ciphertext?: string };
    const data = body.plaintext ? { ciphertext: 'vault:v1:' + k.enc(Buffer.from(body.plaintext, 'base64')).toString('base64') } : { plaintext: k.dec(Buffer.from(body.ciphertext!.slice(9), 'base64')).toString('base64') };
    return { ok: true, status: 200, json: async () => ({ data }) };
  }) as unknown as typeof fetch;
  const kms = vaultTransit({ address: 'https://vault.example.test:8200/', token: 'test-token', keyName: 'uvpq', fetch: fetchFake });
  const key = generateKemKey(KemSuite.XWING);
  const c = await kmsProtectSecretKey(key, kms);
  assert.equal(kmsContainerInfo(c).keyRef, 'transit/uvpq');
  assert.ok((await kmsUnprotectSecretKey(c, kms, Kind.KemSecretKey)).key.publicKey.kid.equals(key.publicKey.kid));
  assert.deepEqual([...new Set(urls)], ['https://vault.example.test:8200/v1/transit/encrypt/uvpq', 'https://vault.example.test:8200/v1/transit/decrypt/uvpq']);
  fail = true;
  await assert.rejects(kmsUnprotectSecretKey(c, kms, Kind.KemSecretKey), code('KEY'));
});

test('Azure Key Vault adapter: A256KW only, RSA wrapping refused', async () => {
  const k = aesKey();
  const client = { async wrapKey(alg: string, key: Uint8Array) { assert.equal(alg, 'A256KW'); return { result: k.enc(key) }; }, async unwrapKey(alg: string, w: Uint8Array) { assert.equal(alg, 'A256KW'); return { result: k.dec(w) }; } };
  for (const alg of ['RSA-OAEP', 'RSA-OAEP-256', 'RSA1_5']) assert.throws(() => azureKeyVault({ client, keyId: 'https://x.vault.azure.net/keys/k', algorithm: alg }), (e: unknown) => e instanceof UvPqError && e.code === 'KEY');
  const kms = azureKeyVault({ client, keyId: 'https://x.managedhsm.azure.net/keys/k' });
  const key = generateSigKey(SigSuite.MLDSA65_ED25519);
  const c = await kmsProtectSecretKey(key, kms);
  assert.ok((await kmsUnprotectSecretKey(c, kms, Kind.SigSecretKey)).key.publicKey.kid.equals(key.publicKey.kid));
});
