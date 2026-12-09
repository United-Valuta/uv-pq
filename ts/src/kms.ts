// UV-PQ secret keys kept under a company's own KMS (KMS_INTEGRATION.md). No new cryptography: a random 32-byte KEK
// protects the UV-PQ secret key with the existing `protectSecretKey({ kek })` (SPEC §8 method 1), and the KMS wraps
// that KEK. Only symmetric 256-bit KMS keys are accepted: a KEK wrapped with RSA or elliptic-curve keys could be
// unwrapped later by a quantum computer from a stored copy, which would undo the point of PQ keys.
//
// Container "UVPQKMS" v1 (all lengths big-endian):
//   'UVPQKMS' 0x01 | kind u8 | kid[16] | u8 len + provider | u16 len + keyRef | u16 len + label     <- header = AAD
//   | u32 len + wrapped KEK | u32 len + protected secret key (UV-PQ object, method KEK)
// The header is passed to the KMS as associated data where the KMS supports it, and is checked again after
// unwrapping (kind, key id and label must match the protected key), so swapping parts between containers fails.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { UvPqError } from './encoding.ts';
import { protectSecretKey, unprotectSecretKey } from './keys.ts';
import type { SecretKey } from './objects.ts';
import type { Policy } from './suites.ts';
import { DEFAULT_POLICY } from './suites.ts';

/** A KMS key that wraps a 32-byte KEK. Every failure must reject (the library fails closed, no fallback). */
export interface KmsWrap {
  /** Short provider name stored in the container, e.g. `aws-kms`. */
  provider: string;
  /** The KMS key's reference (ARN, resource name, key name). Stored in clear in the container; not a secret. */
  keyRef: string;
  /** Must be true: the KMS key is a symmetric 256-bit key (AES-256). Adapters set it; see the file comment. */
  symmetric256: true;
  wrap(kek: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  unwrap(wrapped: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
}

const MAGIC = Buffer.from('UVPQKMS\x01', 'latin1');

function check(kms: KmsWrap): void {
  if (kms.symmetric256 !== true) throw new UvPqError('KEY', 'KMS key must be symmetric 256-bit (RSA/EC wrapping is not quantum-resistant)');
  if (!kms.provider || Buffer.byteLength(kms.provider) > 255) throw new UvPqError('KEY', 'provider name must be 1..255 bytes');
  if (!kms.keyRef || Buffer.byteLength(kms.keyRef) > 65535) throw new UvPqError('KEY', 'keyRef must be 1..65535 bytes');
}

const u16 = (n: number) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32 = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

function header(kind: number, kid: Uint8Array, provider: string, keyRef: string, label: string): Buffer {
  const p = Buffer.from(provider), r = Buffer.from(keyRef), l = Buffer.from(label);
  if (l.length > 65535) throw new UvPqError('ENCODE', 'label too long');
  return Buffer.concat([MAGIC, Buffer.from([kind]), kid, Buffer.from([p.length]), p, u16(r.length), r, u16(l.length), l]);
}

async function kmsCall<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof UvPqError) throw e;
    throw new UvPqError('KEY', 'KMS refused'); // no provider message: it may contain account details
  }
}

/** Protect `sk` under `kms`. Checks that the KMS can unwrap what it just wrapped before returning. */
export async function kmsProtectSecretKey(sk: SecretKey, kms: KmsWrap, label = ''): Promise<Buffer> {
  check(kms);
  const aad = header(sk.kind, sk.publicKey.kid, kms.provider, kms.keyRef, label);
  const kek = randomBytes(32);
  try {
    const wrapped = Buffer.from(await kmsCall(() => kms.wrap(kek, aad)));
    const back = Buffer.from(await kmsCall(() => kms.unwrap(wrapped, aad)));
    const ok = back.length === 32 && timingSafeEqual(back, kek);
    back.fill(0);
    if (!ok) throw new UvPqError('KEY', 'KMS did not return the wrapped key');
    const blob = protectSecretKey(sk, { kek }, label);
    return Buffer.concat([aad, u32(wrapped.length), wrapped, u32(blob.length), blob]);
  } finally {
    kek.fill(0);
  }
}

interface Parsed { kind: number; kid: Buffer; provider: string; keyRef: string; label: string; aad: Buffer; wrapped: Buffer; blob: Buffer }

/** Read the clear header of a container (kind, key id, provider, keyRef, label) without contacting the KMS. */
export function kmsContainerInfo(container: Uint8Array): { kind: number; kid: Buffer; provider: string; keyRef: string; label: string } {
  const { kind, kid, provider, keyRef, label } = parse(container);
  return { kind, kid, provider, keyRef, label };
}

function parse(container: Uint8Array): Parsed {
  const b = Buffer.from(container.buffer, container.byteOffset, container.byteLength);
  let o = 0;
  const take = (n: number) => { if (o + n > b.length) throw new UvPqError('DECODE', 'truncated KMS container'); const s = b.subarray(o, o + n); o += n; return s; };
  if (!take(8).equals(MAGIC)) throw new UvPqError('DECODE', 'not a UV-PQ KMS container (v1)');
  const kind = take(1)[0]!;
  const kid = Buffer.from(take(16));
  const provider = take(take(1)[0]!).toString();
  const keyRef = take(take(2).readUInt16BE()).toString();
  const label = take(take(2).readUInt16BE()).toString();
  const aad = Buffer.from(b.subarray(0, o));
  const wrapped = Buffer.from(take(take(4).readUInt32BE()));
  const blob = Buffer.from(take(take(4).readUInt32BE()));
  if (o !== b.length) throw new UvPqError('DECODE', 'trailing bytes after KMS container');
  return { kind, kid, provider, keyRef, label, aad, wrapped, blob };
}

/** Unwrap with the KMS and return the secret key. `kind` is the expected key kind (`Kind.KemSecretKey` / `Kind.SigSecretKey`). */
export async function kmsUnprotectSecretKey(container: Uint8Array, kms: KmsWrap, kind: SecretKey['kind'], policy: Policy = DEFAULT_POLICY): Promise<{ key: SecretKey; label: string }> {
  check(kms);
  const c = parse(container);
  if (c.provider !== kms.provider || c.keyRef !== kms.keyRef) throw new UvPqError('KEY', 'container was protected under another KMS key');
  if (c.kind !== kind) throw new UvPqError('KEY', 'container holds another key kind');
  const kek = Buffer.from(await kmsCall(() => kms.unwrap(c.wrapped, c.aad)));
  try {
    if (kek.length !== 32) throw new UvPqError('KEY', 'KMS returned a key of the wrong size');
    let out: { key: SecretKey; label: string };
    try {
      out = unprotectSecretKey(c.blob, { kek }, kind, policy);
    } catch (e) {
      if (e instanceof UvPqError && e.code === 'POLICY') throw e;
      throw new UvPqError('AUTH', 'protected key does not open with the unwrapped KEK');
    }
    if (!out.key.publicKey.kid.equals(c.kid) || out.label !== c.label) throw new UvPqError('AUTH', 'container header does not match the protected key');
    return out;
  } finally {
    kek.fill(0);
  }
}

/** Move a container to another KMS key (KMS key rotation or provider move). The UV-PQ secret key is re-protected under a fresh KEK. */
export async function kmsRewrapSecretKey(container: Uint8Array, from: KmsWrap, to: KmsWrap, kind: SecretKey['kind'], policy: Policy = DEFAULT_POLICY): Promise<Buffer> {
  const { key, label } = await kmsUnprotectSecretKey(container, from, kind, policy);
  return kmsProtectSecretKey(key, to, label);
}

// ---- adapters (no SDK dependency: you pass your own, already authenticated client) ----------------------------

const aadHex = (aad: Uint8Array) => Buffer.from(aad).toString('hex');

/**
 * AWS KMS, symmetric key (SYMMETRIC_DEFAULT = AES-256-GCM), AWS SDK for JavaScript v3:
 * `awsKms({ client: new KMSClient({...}), keyId, EncryptCommand, DecryptCommand })`.
 * The header goes into the KMS encryption context (authenticated, logged by CloudTrail; it holds no secret).
 */
export function awsKms(o: { client: { send(cmd: unknown): Promise<unknown> }; keyId: string; EncryptCommand: new (input: unknown) => unknown; DecryptCommand: new (input: unknown) => unknown }): KmsWrap {
  return {
    provider: 'aws-kms', keyRef: o.keyId, symmetric256: true,
    async wrap(kek, aad) {
      const r = await o.client.send(new o.EncryptCommand({ KeyId: o.keyId, Plaintext: kek, EncryptionContext: { uvpq: aadHex(aad) }, EncryptionAlgorithm: 'SYMMETRIC_DEFAULT' })) as { CiphertextBlob?: Uint8Array };
      if (!r.CiphertextBlob) throw new Error('no ciphertext');
      return r.CiphertextBlob;
    },
    async unwrap(wrapped, aad) {
      const r = await o.client.send(new o.DecryptCommand({ KeyId: o.keyId, CiphertextBlob: wrapped, EncryptionContext: { uvpq: aadHex(aad) }, EncryptionAlgorithm: 'SYMMETRIC_DEFAULT' })) as { Plaintext?: Uint8Array };
      if (!r.Plaintext) throw new Error('no plaintext');
      return r.Plaintext;
    },
  };
}

/**
 * Google Cloud KMS, symmetric key (purpose ENCRYPT_DECRYPT, GOOGLE_SYMMETRIC_ENCRYPTION = AES-256-GCM):
 * `gcpKms({ client: new KeyManagementServiceClient(), name: 'projects/…/cryptoKeys/…' })`. The header is the AAD.
 */
export function gcpKms(o: { client: { encrypt(req: unknown): Promise<unknown>; decrypt(req: unknown): Promise<unknown> }; name: string }): KmsWrap {
  return {
    provider: 'gcp-kms', keyRef: o.name, symmetric256: true,
    async wrap(kek, aad) {
      const [r] = await o.client.encrypt({ name: o.name, plaintext: Buffer.from(kek), additionalAuthenticatedData: Buffer.from(aad) }) as [{ ciphertext?: Uint8Array | string }];
      if (!r?.ciphertext) throw new Error('no ciphertext');
      return typeof r.ciphertext === 'string' ? Buffer.from(r.ciphertext, 'base64') : r.ciphertext;
    },
    async unwrap(wrapped, aad) {
      const [r] = await o.client.decrypt({ name: o.name, ciphertext: Buffer.from(wrapped), additionalAuthenticatedData: Buffer.from(aad) }) as [{ plaintext?: Uint8Array | string }];
      if (!r?.plaintext) throw new Error('no plaintext');
      return typeof r.plaintext === 'string' ? Buffer.from(r.plaintext, 'base64') : r.plaintext;
    },
  };
}

/**
 * HashiCorp Vault / OpenBao transit engine, key type `aes256-gcm96`. Uses the HTTP API with your token
 * (`X-Vault-Token`); pass `fetch` to use your own client. Transit gets no AAD here; the header binding is checked
 * by UV-PQ after unwrapping.
 */
export function vaultTransit(o: { address: string; token: string; keyName: string; mount?: string; fetch?: typeof fetch }): KmsWrap {
  const f = o.fetch ?? fetch;
  const url = (op: string) => `${o.address.replace(/\/$/, '')}/v1/${o.mount ?? 'transit'}/${op}/${encodeURIComponent(o.keyName)}`;
  const call = async (op: string, body: unknown) => {
    const r = await f(url(op), { method: 'POST', headers: { 'X-Vault-Token': o.token, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`vault ${r.status}`);
    return (await r.json() as { data?: Record<string, string> }).data ?? {};
  };
  return {
    provider: 'vault-transit', keyRef: `${o.mount ?? 'transit'}/${o.keyName}`, symmetric256: true,
    async wrap(kek) {
      const d = await call('encrypt', { plaintext: Buffer.from(kek).toString('base64') });
      if (!d.ciphertext) throw new Error('no ciphertext');
      return Buffer.from(d.ciphertext);
    },
    async unwrap(wrapped) {
      const d = await call('decrypt', { ciphertext: Buffer.from(wrapped).toString() });
      if (!d.plaintext) throw new Error('no plaintext');
      return Buffer.from(d.plaintext, 'base64');
    },
  };
}

/**
 * Azure Key Vault / Managed HSM `CryptographyClient` (@azure/keyvault-keys) with an AES-256 key and `A256KW`
 * (AES key wrap). RSA wrapping (`RSA-OAEP`, `RSA-OAEP-256`, `RSA1_5`) is refused: see the file comment.
 */
export function azureKeyVault(o: { client: { wrapKey(alg: string, key: Uint8Array): Promise<{ result: Uint8Array }>; unwrapKey(alg: string, wrapped: Uint8Array): Promise<{ result: Uint8Array }> }; keyId: string; algorithm?: string }): KmsWrap {
  const alg = o.algorithm ?? 'A256KW';
  if (alg !== 'A256KW') throw new UvPqError('KEY', `Azure algorithm ${alg} refused: only A256KW (AES-256 key wrap)`);
  return {
    provider: 'azure-key-vault', keyRef: o.keyId, symmetric256: true,
    async wrap(kek) { return (await o.client.wrapKey(alg, kek)).result; },
    async unwrap(wrapped) { return (await o.client.unwrapKey(alg, wrapped)).result; },
  };
}
