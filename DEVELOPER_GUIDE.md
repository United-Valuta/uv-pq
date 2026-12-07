# United Valuta PQ — developer guide

UV-PQ v1 gives you four things: **encrypt for someone** (envelope), **sign**,
**rotate keys**, and **store secret keys safely**. Built on NIST FIPS 203/204/205
(ML-KEM, ML-DSA, SLH-DSA), always hybrid with X25519/Ed25519. Not yet externally audited.

Requirements (TypeScript/Node reference): Node ≥ 24.7 (OpenSSL ≥ 3.5). No npm dependencies.

```ts
import * as uv from './uv-pq/ts/src/index.ts';
uv.assertBackend(); // throws if the runtime lacks FIPS 203/204/205
```

## 1. Encrypt a message or file

```ts
const bob = uv.generateKemKey();                    // keep bob (secret) private
const env = uv.seal(fileBytes, { context: 'uv-cloud/object', recipients: [bob.publicKey] });
const { plaintext } = uv.open(env, { context: 'uv-cloud/object', keys: [bob] });
```
- `context` is mandatory and must match on open. Use `<product>/<purpose>`, e.g.
  `uv-mail/body`, `uvchat/attachment`, `uv-backup/archive`.
- Many recipients: pass several public keys (max 1024).
- Sender authenticity: add `signer: aliceSigKey` to `seal`, and on `open` pass
  `signers: [alicePub], requireSignature: true`.

## 2. Sign and verify

```ts
const k = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const sig = uv.sign(k, 'uv-auth/access-token', tokenBytes);
uv.verify(k.publicKey, 'uv-auth/access-token', tokenBytes, sig); // true / false
```
Pick the suite by purpose:
| Purpose | Suite |
|---|---|
| tokens, messages, API requests | `MLDSA65_ED25519` |
| identities that live for years, treasury policies | `MLDSA87_ED25519` |
| root keys, release/update signing (rarely used, long-lived) | `SLHDSA128S_ED25519` (slow to sign, ~1–3 s; fast verify) |
| roots of trust that must outlive everything else (category 5) | `SLHDSA256S_ED25519` (sign ~4.5 s on a laptop, 29.9 kB signature; verify ~7 ms) |

Restrict verifiers: `uv.verify(pub, ctx, msg, sig, { kem: [], aead: [], sig: [uv.SigSuite.SLHDSA128S_ED25519] })`.

## 3. Rotate keys

```ts
const ring = new uv.Keyring();
ring.add(oldKey);           // active
ring.add(newKey);           // newKey active, oldKey -> decrypt-only
const moved = uv.rewrap(env, { using: ring.usable(uv.Kind.KemSecretKey), add: [newKey.publicKey], remove: [oldKey.publicKey.kid] });
// after every stored object is moved:
ring.retire(oldKey.publicKey.kid);
```
Publish the change with a signed statement:
`uv.issueRotation({ authority, oldKey, newKey, newSecret?, issuedAtMs, oldKeyNotAfterMs, reason })`
and check it with `uv.verifyRotation(statement, authorityPub)`.

## 4. Store secret keys

```ts
const blob = uv.protectSecretKey(key, { kek: kmsProvided32Bytes }, 'mail-server-2026');
const { key } = uv.unprotectSecretKey(blob, { kek }, uv.Kind.KemSecretKey);
// for people: { passphrase } (Argon2id, 64 MiB default)
```
Never put secret keys, KEKs or passphrases in source, logs, or environment files committed to git.

## 5. Errors
Everything throws `UvPqError` with a stable `code`: `DECODE`, `VERSION`, `SUITE`,
`POLICY`, `CONTEXT`, `NO_KEY`, `AUTH`, `TRUNCATED`, `UNSIGNED`, `SIGNER_UNKNOWN`,
`BAD_SIGNATURE`, `KEY`, `BACKEND`. Treat every error as "reject"; never retry with a weaker policy.

## 6. Tests you can run
```
cd uv-pq/ts
node --test test/*.test.ts     # unit, X-Wing KAT, liboqs cross-check, v1 vectors, fuzz smoke
node test/fuzz.ts 5000         # longer fuzz
node tools/ct-check.ts         # indicative timing check
```

## 7. Other languages
| Platform | Use | Proof |
|---|---|---|
| Node/server | `ts/` (OpenSSL 3.5) | 26 tests |
| Rust (server, desktop, wallet core) | `rust/uvpq` | 6 tests incl. X-Wing KAT, liboqs, vectors, 60k-round fuzzer |
| Flutter / Dart (app, UVChat) | `dart/uvpq` over `uvpq_ffi` | 5 tests, opens TS-made vectors |
| Android / Kotlin / Java | `jvm/` (`com.unitedvaluta.pq.UvPq`) over `uvpq_ffi --features jni` | 37 checks on JDK 21 |
| Browser / Web Workers | `wasm/uvpq-wasm.mjs` + `uvpq_ffi.wasm` | 4 tests in Node incl. two-way interop with `ts/` |
| iOS / Swift, C, C++ | `rust/uvpq-ffi/include/uvpq.h` (staticlib) | C ABI shared with Dart; no Swift wrapper yet |

Every implementation must pass the three vector files in `uv-pq/vectors/`.
Android arm64, armv7 and x86_64 libraries are built with NDK 27; the arm64 and armv7 builds ran on a
Galaxy A54. iOS needs Xcode (macOS). The code has no platform-specific parts besides the OS random source.
