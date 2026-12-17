# Integrating UV-PQ into your stack

Status 2026-12-09, `0.1.0-preview.9`. UV-PQ is built on NIST FIPS 203/204/205, always hybrid by default, and is
not yet externally audited. No package is on a registry yet: install from the GitHub source (README.md).

Every stack below does the same four things with the same bytes, so an object made in one opens in all others:

1. **Generate keys** for a profile (`INTERACTIVE` for sessions/messages, `LONG_LIVED` for data at rest, `PURE_PQ` opt-in).
2. **Seal / open** data for one or more recipients (hybrid KEM + AES-256-GCM, key-committing envelope).
3. **Sign / verify** with a context string that says what the signature is for.
4. **Protect secret keys** at rest (your KMS, a 32-byte KEK, a passphrase, or phone hardware).

Status column: **tested** = the snippet runs in this repository's tests; **CI** = the binding's tests are written
and run in CI, not on the development machine; **docs** = configuration taken from the vendor's documentation,
not run by UV-PQ.

| Stack | Package / entry point | Status |
|---|---|---|
| Node.js ≥ 24.7 (TypeScript/JavaScript) | `ts/` (`uvpq`), OpenSSL 3.5 through `node:crypto` | tested (this page) |
| Rust | `rust/uvpq` | CI |
| C / C++ | `rust/uvpq-ffi/include/uvpq.h` | CI |
| Python 3.9+ | `python/uvpq` (ctypes, standard library only) | CI |
| Go 1.22+ | `go/uvpq` (cgo) | CI |
| Swift (iOS/macOS/Linux) | `swift/` (SwiftPM, C target) | CI on Linux; Apple builds need a Mac |
| Kotlin / Java (Android, JVM) | `jvm/` (`com.unitedvaluta.pq.UvPq`) | CI |
| Dart / Flutter | `dart/uvpq` | CI |
| Browser / Web Workers | `wasm/uvpq-wasm.mjs` | CI |
| TLS (any server) | `TLS_INTEGRATION.md` | Node tested; other servers docs |
| KMS (AWS, Google Cloud, Vault, Azure) | `KMS_INTEGRATION.md` | tested with stand-ins, no real KMS |

## Node.js / TypeScript

```ts
// tested: node-basics
import { randomBytes } from 'node:crypto';
import * as uv from '@united-valuta/uvpq';

// 1. keys (store the secret key protected, publish the public key)
const kem = uv.generateKemKeyForProfile(uv.Profile.LONG_LIVED);    // ML-KEM-1024 + P-384
const signer = uv.generateSigKeyForProfile(uv.Profile.INTERACTIVE); // ML-DSA-65 + Ed25519

// 2. seal for a recipient, signed; open requires that signer
const env = uv.seal(Buffer.from('invoice 2026-001'), { context: 'acme/invoices', recipients: [kem.publicKey], signer });
const opened = uv.open(env, { context: 'acme/invoices', keys: [kem], signers: [signer.publicKey], requireSignature: true });
if (opened.plaintext.toString() !== 'invoice 2026-001') throw new Error('round trip');

// 3. detached signature over your own bytes
const sig = uv.sign(signer, 'acme/release-manifest', Buffer.from('{"version":"1.2.3"}'));
if (!uv.verify(signer.publicKey, 'acme/release-manifest', Buffer.from('{"version":"1.2.3"}'), sig)) throw new Error('verify');

// 4. protect the secret key with a 32-byte KEK from your key store (see KMS_INTEGRATION.md for a KMS)
const kek = randomBytes(32); // example only: in production the KEK comes from your key store or KMS
const blob = uv.protectSecretKey(kem, { kek }, 'acme-invoices-2026');
const again = uv.unprotectSecretKey(blob, { kek }, uv.Kind.KemSecretKey).key;
if (!again.publicKey.kid.equals(kem.publicKey.kid)) throw new Error('protect');
```

Public keys travel as bytes: `uv.encodePublicKey(pk)` / `uv.decodePublicKey(bytes, uv.Kind.KemPublicKey)`.
Errors are `UvPqError` with a stable `code` (`API_STABILITY.md`); treat every error as reject.

## Rust

```rust
use uvpq::{generate_kem_key_for, generate_sig_key_for, open, seal, sign, verify, OpenOptions, Policy, Profile, SealOptions};

let kem = generate_kem_key_for(Profile::LongLived);
let signer = generate_sig_key_for(Profile::Interactive, false);
let env = seal(b"invoice 2026-001", &SealOptions { context: "acme/invoices", recipients: &[kem.public_key.clone()], signer: Some(&signer) })?;
let keys = [&kem];
let opened = open(&env, &OpenOptions { context: "acme/invoices", keys: &keys, signers: &[signer.public_key.clone()],
                                      require_signature: true, allow_unsigned: false, policy: Policy::default() })?;
let sig = sign(&signer, "acme/release-manifest", b"{\"version\":\"1.2.3\"}")?;
assert!(verify(&signer.public_key, "acme/release-manifest", b"{\"version\":\"1.2.3\"}", &sig, &Policy::default())?);
```
Protect keys with `uvpq::protect_secret_key(&sk, &Protector::Kek(&kek32), "label")`. Secret material is `Zeroizing`.

## C / C++

Link `uvpq_ffi` (static or shared, `cargo build --release -p uvpq-ffi`) and include `uvpq.h`. Every function
returns `0` on success or a negative error code; output buffers are `uvpq_buf` and must be freed with
`uvpq_buf_free`. Lists (recipients, keys, signers) are framed: a big-endian `u32` length before each item.
`uvpq_verify` returns `1` (valid) or `0` (invalid); the default policy refuses pure ML-DSA-87, use
`uvpq_verify_cnsa2` for that. Call `uvpq_selftest()` once at start-up.

## Python

```python
from uvpq import UvPq, KemSuite, SigSuite   # set UVPQ_LIB to the uvpq_ffi library path
uv = UvPq()
kem = uv.generate_kem_key(KemSuite.MLKEM1024_P384)
signer = uv.generate_sig_key(SigSuite.MLDSA65_ED25519)
env = uv.seal(b"invoice 2026-001", "acme/invoices", [kem.public], signer=signer.secret)
opened = uv.open(env, "acme/invoices", [kem.secret], signers=[signer.public], require_signature=True)
sig = uv.sign(signer.secret, "acme/release-manifest", b'{"version":"1.2.3"}')
assert uv.verify(signer.public, "acme/release-manifest", b'{"version":"1.2.3"}', sig)
blob = uv.protect_with_kek(kem.secret, kek32, "acme-invoices-2026")
```

## Go

```go
import "github.com/United-Valuta/uv-pq/go/uvpq" // cgo; CGO_LDFLAGS points at uvpq_ffi

kem, _ := uvpq.GenerateKemKey(uvpq.KemMLKEM1024P384)
signer, _ := uvpq.GenerateSigKey(uvpq.SigMLDSA65Ed)
env, _ := uvpq.Seal([]byte("invoice 2026-001"), "acme/invoices", [][]byte{kem.Public}, signer.Secret)
opened, err := uvpq.Open(env, "acme/invoices", [][]byte{kem.Secret}, [][]byte{signer.Public}, 1) // 1 = require a signature
sig, _ := uvpq.Sign(signer.Secret, "acme/release-manifest", manifest)
ok, err := uvpq.Verify(signer.Public, "acme/release-manifest", manifest, sig)
```

## Swift

```swift
import UvPq
let kem = try UvPq.generateKemKey(KemSuite.mlKem1024P384)
let signer = try UvPq.generateSigKey(SigSuite.mlDsa65Ed25519)
let env = try UvPq.seal(Data("invoice 2026-001".utf8), context: "acme/invoices", recipients: [kem.public_], signer: signer.secret)
let opened = try UvPq.open(env, context: "acme/invoices", keys: [kem.secret], signers: [signer.public_], requireSignature: true)
```
On iOS, keep the secret key wrapped by the Secure Enclave: `UvPq.protectWithHardware` (`platform/README.md`).

## Kotlin / Java, Dart / Flutter, browser

Same calls, same arguments; see `jvm/README.md`, `dart/uvpq/README.md` and `wasm/README.md`. On Android, wrap
secret keys with StrongBox or TEE Keystore (`UvPq.protectWithHardware`, `DEVELOPER_GUIDE.md` §4a).

## Choosing context strings

A context says what a signature or envelope is for, e.g. `acme/invoices`, `acme/backup/v1`. Use one per purpose
and never reuse one for a different meaning: a signature made for one context does not verify under another.
`uvpq-seal/`, `uvpq-provenance/` and `uvpq-rotation` are reserved for the library.
