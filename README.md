# United Valuta PQ (UV-PQ v1)

[![formal](https://github.com/United-Valuta/uv-pq/actions/workflows/formal.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/formal.yml) [![cryptoverif](https://github.com/United-Valuta/uv-pq/actions/workflows/cryptoverif.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/cryptoverif.yml) [![kani](https://github.com/United-Valuta/uv-pq/actions/workflows/kani.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/kani.yml) [![ct-valgrind](https://github.com/United-Valuta/uv-pq/actions/workflows/ct-valgrind.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/ct-valgrind.yml) [![fuzz](https://github.com/United-Valuta/uv-pq/actions/workflows/fuzz.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/fuzz.yml) [![cflite](https://github.com/United-Valuta/uv-pq/actions/workflows/cflite.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/cflite.yml) [![supply-chain](https://github.com/United-Valuta/uv-pq/actions/workflows/supply-chain.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/supply-chain.yml) [![reproducible](https://github.com/United-Valuta/uv-pq/actions/workflows/reproducible.yml/badge.svg?branch=adoption-20261209)](https://github.com/United-Valuta/uv-pq/actions/workflows/reproducible.yml)

Post-quantum security for messages, files, connections, signatures and storage —
issued by United Valuta, usable by UV products and by other companies.

**Built on NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), always
hybrid with X25519, P-384 or Ed25519. Not yet externally audited.** UV invents no primitives;
UV's contribution is the protocol, API, key management, test vectors and specification.

Status: **preview `0.1.0-preview.10`** — the wire format (UV-PQ v1 objects, envelope format v2 = key-committing by default) is fixed by test vectors, the API may
still change. Licence: [Apache-2.0](LICENSE) OR [MIT](LICENSE-MIT), at your option. Not "quantum-proof", not certified: it is built on the NIST
standards above, tested internally and through a public challenge, and not yet independently audited.

Install from GitHub (source):

```
git clone https://github.com/United-Valuta/uv-pq.git
cd uv-pq/ts && npm ci && npm run build      # TypeScript, Node >= 24.7 (OpenSSL 3.5)
cd ../rust && cargo build --release        # Rust core + C ABI (uvpq, uvpq-ffi)
```

| Document | Content |
|---|---|
| [SPEC.md](SPEC.md) | wire format, suites, derivations, downgrade rules |
| [THREAT_MODEL.md](THREAT_MODEL.md) | adversaries, mitigations, residual risk |
| [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) | how to use it (encrypt, sign, rotate, store keys) |
| [ADOPTION_GUIDE.md](ADOPTION_GUIDE.md) | moving a company to post-quantum, step by step |
| [docs/INTEGRATE.md](docs/INTEGRATE.md) | the same four tasks in Node, Rust, C, Python, Go, Swift, Kotlin/Java, Dart, browser |
| [TLS_INTEGRATION.md](TLS_INTEGRATION.md) | hybrid TLS profile, server configs, endpoint check, PQ channel binding |
| [KMS_INTEGRATION.md](KMS_INTEGRATION.md) | UV-PQ keys under AWS KMS, Google Cloud KMS, Vault, Azure Key Vault |
| [CRYPTO_AGILITY_RUNBOOK.md](CRYPTO_AGILITY_RUNBOOK.md) | profile switch and key rotation, tested |
| [DESIGN_RATIONALE.md](DESIGN_RATIONALE.md) | why it is built this way, alternatives, costs |
| [API_STABILITY.md](API_STABILITY.md) | what is fixed, what can change, error codes |
| [assurance-lab/README.md](assurance-lab/README.md) | public per-commit test report (self-tested, not a validation) |
| [docs/STATUS.md](docs/STATUS.md) | status matrix: what is proven, tested, designed or planned, generated from the evidence register |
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
