# Provenance of cryptographic code used by UV-PQ

UV-PQ contains **no implementation of any cryptographic primitive**. It calls:

| Library | Version (measured 2026-12-07) | Source | Used for | Audit / standing |
|---|---|---|---|---|
| OpenSSL (bundled in Node.js) | 3.5.7, Node 24.19.0 | nodejs.org official Windows build | ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-SHA2-128s/256s, X25519, Ed25519, AES-256-GCM, SHA-2/3, SHAKE, HKDF, Argon2id | OpenSSL 3.5 is an LTS release; its PQ code is maintained by the OpenSSL project. FIPS-provider validation of the PQ algorithms is not claimed here. |
| liboqs (Open Quantum Safe) | 0.16.0, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183` | built from the official liboqs 0.16.0 tag (tag commit verified before build); the same build UV's messaging app uses | cross-check only (and UVChat's production FFI) | Linux Foundation PQCA project; ML-KEM from mlkem-native, ML-DSA from mldsa-native (formally verified components in parts). Windows test DLL sha256 `acf9cc37dd956e00591fe125c7b1e1b759e1bcf2f2ed5d0d4f00983838da6af3`. |
| X-Wing test vector | draft-connolly-cfrg-xwing-kem-11, Appendix C, vector 1 | ietf.org archive, retrieved 2026-12-07 | KAT for the hybrid KEM | IETF draft (code components under the IETF Trust licence) |

Rust core (`rust/uvpq`, built 2026-12-07 with Rust 1.100.1, `stable-x86_64-pc-windows-gnu`,
installer sha256 verified). Versions pinned with `=` in `Cargo.toml`; exact checksums in `Cargo.lock`
(98 crates in total including the FFI/JNI layer, all from crates.io):

| Crate | Version | Cargo.lock checksum (prefix) | Used for |
|---|---|---|---|
| `ml-kem` | 0.3.4 | `84ca78b66f46050d` | ML-KEM-768 (FIPS 203) inside X-Wing |
| `ml-dsa` | 0.1.2 | `6f6d49c3f3f0e10e` | ML-DSA-65/87 (FIPS 204) |
| `slh-dsa` | 0.2.0 | `0dd7976c8380341e` | SLH-DSA-SHA2-128s and -256s (FIPS 205) |
| `x25519-dalek` / `curve25519-dalek` | 3.0.0 / 5.1.0 | `e7e8131a03190127` / `94c1aa5a9b7626ed` | X25519 |
| `ed25519-dalek` | 3.0.0 | `6ebaa1a2bf1290ab` | Ed25519 (strict verify) |
| `aes-gcm` / `aes` | 0.11.1 / 0.9.4 | `7f2b8006a0c83f52` / `fc0fc36d7440d015` | AES-256-GCM |
| `hkdf` + `sha2` | 0.13.0 + 0.11.3 | `4aaa26c720c68b86` / `820083d430c52864` | HKDF-SHA-512, SHA-512 |
| `sha3` / `shake` | 0.12.0 / 0.1.0 | `bc9bad02c2638272` / `09057cb2149ad4cb` | SHA3-256, SHAKE256 |
| `argon2` | 0.6.0 | `134c52ddac6d63c5` | Argon2id (passphrase-protected keys) |
| `zeroize`, `subtle`, `getrandom` | 1.9.2, 2.6.1, 0.4.3 | see lock | wiping, constant-time compare, OS randomness |
| `jni` (only `uvpq-ffi --features jni`) | 0.21.1 | `1a87aa2bb7d2af34` | JNI glue for Kotlin/Java; no cryptography |
| Dart `ffi` package (only `dart/uvpq`) | ^2.1.4 (from local pub cache) | `dart/uvpq/pubspec.lock`, not committed | native memory for the Dart binding; no cryptography |

Status of these crates, stated honestly: they are maintained by the RustCrypto / dalek
projects. `ml-dsa` and `slh-dsa` are pre-1.0. UV has **not** verified whether any of them
has had an independent audit; treat that as unknown until checked against the projects'
own audit pages. Correctness here is shown only by our tests: the IETF X-Wing vector,
all 20 liboqs 0.16.0 cases (ML-KEM-768/1024 keygen+encaps+decaps, ML-DSA-65/87 keygen+verify,
SLH-DSA verify), every UV-PQ v1 vector, and byte-level interop with the TS reference.

Local build note: on this Windows GNU toolchain (no MinGW assembler) `getrandom` is built with
its documented `windows_legacy` backend (RtlGenRandom), set in `rust/uvpq/.cargo/config.toml`.
That file affects only builds started in that folder; MSVC/Linux/macOS builds use the default.
For `wasm32-unknown-unknown` the same file selects getrandom's documented `custom` backend; UV's hook
(`uvpq-ffi/src/wasm.rs`) calls the host's `crypto.getRandomValues` and fails closed if it is missing.
Android builds use getrandom's default (the `getrandom` syscall) and NDK 27.0.12077973 clang as linker.

Still open: an `aws-lc-rs` backend (the UV Browser already ships it via rustls 0.23.48).
Rule unchanged: reuse what UV products ship before adding anything; every backend must
pass the same vectors.
