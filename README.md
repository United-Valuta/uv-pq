# UV-PQ — hybrid post-quantum encryption and signatures

**Encrypt, sign and store data so that it stays protected against both today's attackers and future quantum computers.**
UV-PQ combines the NIST post-quantum standards with established classical algorithms in one API, in TypeScript, Rust, C,
Python, Go, Swift, Kotlin/Java, Dart and the browser.

[![CI](https://github.com/United-Valuta/uv-pq/actions/workflows/ci.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/ci.yml) [![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)](#license) [![formal](https://github.com/United-Valuta/uv-pq/actions/workflows/formal.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/formal.yml) [![fuzz](https://github.com/United-Valuta/uv-pq/actions/workflows/fuzz.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/fuzz.yml) [![ct-valgrind](https://github.com/United-Valuta/uv-pq/actions/workflows/ct-valgrind.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/ct-valgrind.yml) [![reproducible](https://github.com/United-Valuta/uv-pq/actions/workflows/reproducible.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/reproducible.yml)

## Why

Data encrypted today can be recorded now and decrypted later ("harvest now, decrypt later"). UV-PQ makes every
object hybrid: an attacker has to break **both** a NIST post-quantum algorithm **and** a classical one. UV-PQ invents
no primitives; it composes maintained upstream implementations and adds the protocol, API, key management, test
vectors and specification.

## Algorithms

| Use | Post-quantum (NIST) | Classical partner |
|---|---|---|
| Key encapsulation | ML-KEM-768 / ML-KEM-1024 (FIPS 203) | X25519 (X-Wing) or P-384 |
| Signatures | ML-DSA-65 / ML-DSA-87 (FIPS 204) | Ed25519 or P-384 |
| Long-term root signatures | SLH-DSA (FIPS 205) | — |
| Optional second PQ anchor (Rust) | FrodoKEM-1344 + ML-KEM-1024 | P-384 |

Profiles: `INTERACTIVE` for sessions and messages, `LONG_LIVED` for data at rest, backups and identity keys (SPEC §3).

## Install (from source)

```
git clone https://github.com/United-Valuta/uv-pq.git
cd uv-pq/ts && npm ci && npm run build      # TypeScript, Node >= 24.7 (OpenSSL 3.5)
cd ../rust && cargo build --release        # Rust core + C ABI
```

No package-registry release yet; see [RELEASE.md](RELEASE.md).

## Example (TypeScript)

```ts
import * as uv from '@united-valuta/uvpq';

const kem = uv.generateKemKeyForProfile(uv.Profile.LONG_LIVED);     // ML-KEM-1024 + P-384
const signer = uv.generateSigKeyForProfile(uv.Profile.INTERACTIVE); // ML-DSA-65 + Ed25519

const env = uv.seal(Buffer.from('invoice 2026-001'), { context: 'acme/invoices', recipients: [kem.publicKey], signer });
const opened = uv.open(env, { context: 'acme/invoices', keys: [kem], signers: [signer.publicKey], requireSignature: true });

const sig = uv.sign(signer, 'acme/release-manifest', Buffer.from('{"version":"1.2.3"}'));
uv.verify(signer.publicKey, 'acme/release-manifest', Buffer.from('{"version":"1.2.3"}'), sig); // true
```

## Example (Rust)

```rust
use uvpq::{generate_kem_key_for, generate_sig_key_for, open, seal, OpenOptions, Policy, Profile, SealOptions};

let kem = generate_kem_key_for(Profile::LongLived);
let signer = generate_sig_key_for(Profile::Interactive, false);
let env = seal(b"invoice 2026-001", &SealOptions { context: "acme/invoices", recipients: &[kem.public_key.clone()], signer: Some(&signer) })?;
let keys = [&kem];
let opened = open(&env, &OpenOptions { context: "acme/invoices", keys: &keys, signers: &[signer.public_key.clone()],
                                      require_signature: true, allow_unsigned: false, policy: Policy::default() })?;
```

## Example (Python)

```python
from uvpq import UvPq, KemSuite, SigSuite   # set UVPQ_LIB to the uvpq_ffi library path
uv = UvPq()
kem = uv.generate_kem_key(KemSuite.MLKEM1024_P384)
signer = uv.generate_sig_key(SigSuite.MLDSA65_ED25519)
env = uv.seal(b"invoice 2026-001", "acme/invoices", [kem.public], signer=signer.secret)
opened = uv.open(env, "acme/invoices", [kem.secret], signers=[signer.public], require_signature=True)
```

Go, Swift, C, Kotlin/Java, Dart and browser: [docs/INTEGRATE.md](docs/INTEGRATE.md) (every snippet there is run in CI).

## Coming next: PQ-NEXT

### Keys that no one holds alone

What if a secret key never existed in one place, not even for a moment, and stayed safe even when some of the people
guarding it lie, disappear or get hacked? That is the question behind PQ-NEXT, our next research track on top of
UV-PQ: shared custody of keys that is post-quantum and checks every participant instead of trusting them.

⭐ **Watch or star this repo to follow it.**

### Beyond post-quantum

We are already researching, analysing and modelling what may come after the post-quantum era: new attack classes
(including AI-driven cryptanalysis), hybrids built on different mathematical foundations, and cryptographic agility,
so systems can switch quickly when an assumption breaks.

## Status (honest)

- **Preview `0.1.0-preview.10`.** The wire format is fixed by test vectors; the API may still change.
- **Not externally audited and not certified.** Tested internally (vectors, Wycheproof, ACVP demo, fuzzing,
  constant-time checks, formal models) and through a public [challenge](challenge/RULES.md). We do not call it
  "quantum-proof": it is built on the NIST standards, and its security rests on them and on the classical partner.
- What is formally verified, model verified, tested, designed or planned: [docs/STATUS.md](docs/STATUS.md).

More: [unitedvaluta.com/postquantum](https://unitedvaluta.com/postquantum) · Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) ·
Security reports: [SECURITY.md](SECURITY.md) (security@unitedvaluta.com, not public issues).

## Documentation

| Document | Content |
|---|---|
| [SPEC.md](SPEC.md) | wire format, suites, derivations, downgrade rules |
| [THREAT_MODEL.md](THREAT_MODEL.md) | adversaries, mitigations, residual risk |
| [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) | how to use it (encrypt, sign, rotate, store keys) |
| [ADOPTION_GUIDE.md](ADOPTION_GUIDE.md) | moving a company to post-quantum, step by step |
| [docs/FOR_BANKS_AND_GOVERNMENT.md](docs/FOR_BANKS_AND_GOVERNMENT.md) | for banks and public-sector teams: Java JCA, .NET, KMS/HSM/PKCS #11, FIPS status, migration steps |
| [docs/INTEGRATE.md](docs/INTEGRATE.md) | the same four tasks in Node, Rust, C, Python, Go, Swift, Kotlin/Java, Dart, browser |
| [TLS_INTEGRATION.md](TLS_INTEGRATION.md) | hybrid TLS profile, server configs, endpoint check, PQ channel binding |
| [KMS_INTEGRATION.md](KMS_INTEGRATION.md) | UV-PQ keys under AWS KMS, Google Cloud KMS, Vault, Azure Key Vault |
| [CRYPTO_AGILITY_RUNBOOK.md](CRYPTO_AGILITY_RUNBOOK.md) | profile switch and key rotation, tested |
| [DESIGN_RATIONALE.md](DESIGN_RATIONALE.md) | why it is built this way, alternatives, costs |
| [API_STABILITY.md](API_STABILITY.md) | what is fixed, what can change, error codes |
| [assurance-lab/README.md](assurance-lab/README.md) | public per-commit test report (self-tested, not a validation) |
| [docs/STATUS.md](docs/STATUS.md) | status matrix: what is formally verified, model verified, tested, designed or planned, generated from the evidence register |
| [PROVENANCE.md](PROVENANCE.md) | which upstream libraries, which versions, and their verification/audit status |
| [SECURITY.md](SECURITY.md) | how to report a vulnerability |
| [challenge/RULES.md](challenge/RULES.md) | public "Break UV-PQ" challenge (round 1 open) |
| [rust/README.md](rust/README.md) | Rust core, C ABI, JNI; tests, fuzzer, timing check |
| [dart/uvpq/README.md](dart/uvpq/README.md) | Dart/Flutter binding |
| [jvm/README.md](jvm/README.md) | Kotlin/Java (Android, JVM) binding |
| [wasm/README.md](wasm/README.md) | browser build (WebAssembly) |

Code: `ts/` — TypeScript reference on Node ≥ 24.7 (OpenSSL 3.5), zero dependencies.
`rust/` — Rust core (RustCrypto) + `uvpq-ffi` C ABI/JNI/WASM; `dart/uvpq`, `jvm/` and `wasm/` bind to it.
All four pass the same vectors and open each other's objects.
Vectors: `vectors/` — X-Wing draft-11 KAT, MLKEM1024-P384 KAT (concrete-hybrid-kems-04 B.3), liboqs 0.16.0 cross-check, UV-PQ v1 interop vectors.
Two profiles: `LONG_LIVED` (ML-KEM-1024 + P-384, ML-DSA-87) for data at rest, backups, mail store, cloud objects,
rotation statements and identity keys; `INTERACTIVE` (X-Wing, ML-DSA-65) for sessions and messages (SPEC §3.1).
Opt-in: `PURE_PQ` (CNSA 2.0 algorithms) and, in Rust, `DIVERSE_PQ` (KEM `0x0004`: FrodoKEM-1344 + ML-KEM-1024 + P-384,
a second post-quantum anchor from different mathematics; SPEC §3.3).
`vectors/uvpq-v1-vectors.json` contains **test-only** keys derived from public labels; never use them for real data.

```
cd ts && node --test test/*.test.ts
```

## License

Apache-2.0 ([LICENSE](LICENSE)) OR MIT ([LICENSE-MIT](LICENSE-MIT)), at your option. Issued by United Valuta.
