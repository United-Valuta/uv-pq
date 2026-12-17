# UV-PQ KMS integration

Status 2026-12-09. Keep UV-PQ secret keys (ML-KEM, ML-DSA, SLH-DSA hybrids) under the key management system you
already run, so access control, audit logs and key rotation stay where your security team expects them.

## How it works

No new cryptography. A random 32-byte KEK protects the UV-PQ secret key with the existing UV-PQ protected-key
object (`protectSecretKey({ kek })`, SPEC §8 method 1, AES-256-GCM). Your KMS wraps that KEK. The result is one
container (`UVPQKMS` v1, format in `ts/src/kms.ts`) that you can store anywhere: a database row, a file, a secret
manager. Without a successful KMS call it is useless.

* **Symmetric KMS keys only.** A KEK wrapped with an RSA or elliptic-curve KMS key could later be unwrapped by a
  quantum computer from a stored copy, which would undo the point of post-quantum keys. AES-256 is not affected
  that way. Adapters refuse asymmetric wrapping.
* **Bound to its context.** The container header (key kind, key id, provider, KMS key reference, label) is sent
  as associated data where the KMS supports it (AWS encryption context, Google Cloud AAD) and is checked again
  after unwrapping for all providers. Swapping parts between containers fails.
* **Fails closed.** A refusing KMS, a wrong-size answer, another KMS key, another key kind or any changed byte
  gives an error (`KEY` or `AUTH`); provider error messages are not passed through (they can contain account
  details).
* **Checked on creation.** Protect unwraps once before it returns, so a container is never written for a KMS key
  that cannot give it back.

## Adapters (no SDK dependency: you pass your own authenticated client)

| Provider | Adapter | KMS key | AAD at the KMS | Tested |
|---|---|---|---|---|
| AWS KMS | `awsKms({ client, keyId, EncryptCommand, DecryptCommand })` | symmetric (`SYMMETRIC_DEFAULT`) | encryption context `uvpq` | stand-in |
| Google Cloud KMS | `gcpKms({ client, name })` | `ENCRYPT_DECRYPT`, `GOOGLE_SYMMETRIC_ENCRYPTION` | `additionalAuthenticatedData` | stand-in |
| HashiCorp Vault / OpenBao transit | `vaultTransit({ address, token, keyName })` | `aes256-gcm96` | no (checked after unwrap) | stand-in (HTTP) |
| Azure Key Vault / Managed HSM | `azureKeyVault({ client, keyId })` | AES-256, `A256KW` | no (checked after unwrap) | stand-in |
| Anything else | implement `KmsWrap` (`wrap`/`unwrap`, 32 bytes) | AES-256 | your choice | — |

"Stand-in" means `ts/test/kms.test.ts` runs each adapter against an in-process double with the same request and
response shapes; no real KMS was contacted. Run one end-to-end check against your own KMS before production.

```ts
// AWS (SDK v3); credentials come from your normal AWS configuration, never from code
import { KMSClient, EncryptCommand, DecryptCommand } from '@aws-sdk/client-kms';
const kms = uv.awsKms({ client: new KMSClient({ region: 'eu-central-1' }), keyId: process.env.UVPQ_KMS_KEY_ARN!, EncryptCommand, DecryptCommand });
const container = await uv.kmsProtectSecretKey(secretKey, kms, 'invoices-2026');
const { key } = await uv.kmsUnprotectSecretKey(container, kms, uv.Kind.KemSecretKey);
```

The IAM policy for the service needs only `kms:Encrypt` and `kms:Decrypt` on that key; add a condition on
`kms:EncryptionContextKeys` = `uvpq` if you want the key usable for UV-PQ containers only.

## Your own adapter (tested)

```ts
// tested: kms-custom-adapter
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import * as uv from '@united-valuta/uvpq';

// Example only: an in-memory AES-256-GCM key standing in for your KMS key.
const kmsKey = randomBytes(32);
const myKms: uv.KmsWrap = {
  provider: 'example-kms', keyRef: 'keys/uvpq-2026', symmetric256: true,
  async wrap(kek, aad) {
    const n = randomBytes(12), c = createCipheriv('aes-256-gcm', kmsKey, n).setAAD(aad);
    return Buffer.concat([n, c.update(kek), c.final(), c.getAuthTag()]);
  },
  async unwrap(w, aad) {
    const b = Buffer.from(w), d = createDecipheriv('aes-256-gcm', kmsKey, b.subarray(0, 12)).setAAD(aad);
    d.setAuthTag(b.subarray(b.length - 16));
    return Buffer.concat([d.update(b.subarray(12, b.length - 16)), d.final()]);
  },
};

const signer = uv.generateSigKeyForProfile(uv.Profile.LONG_LIVED);
const container = await uv.kmsProtectSecretKey(signer, myKms, 'release-signing');
console.assert(uv.kmsContainerInfo(container).keyRef === 'keys/uvpq-2026');
const { key } = await uv.kmsUnprotectSecretKey(container, myKms, uv.Kind.SigSecretKey);
if (!uv.verify(signer.publicKey, 'acme/release', Buffer.from('v1'), uv.sign(key, 'acme/release', Buffer.from('v1')))) throw new Error('kms');
```

## Rotation

* **KMS key rotation** (new KMS key, or moving to another provider): `kmsRewrapSecretKey(container, oldKms,
  newKms, kind)` re-protects the same UV-PQ key under a fresh KEK wrapped by the new KMS key. Automatic KMS-side
  rotation that keeps old key versions (AWS, Google Cloud, Vault) needs no action from UV-PQ.
* **UV-PQ key rotation** (new ML-KEM / ML-DSA key): `CRYPTO_AGILITY_RUNBOOK.md`. Protect the new key with
  `kmsProtectSecretKey` like the old one.

## Limits

The secret key exists in your process memory while it is used (as with any software key); JavaScript cannot
reliably wipe memory. The KMS sees the KEK, not the UV-PQ key. UV-PQ cannot check how your KMS is configured or
who can call it. Rust and the C ABI have the KEK primitive (`Protector::Kek`) but no KMS adapters yet. Not
externally audited.
