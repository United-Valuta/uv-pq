# Provenance of cryptographic code used by UV-PQ

UV-PQ contains **no implementation of any cryptographic primitive**. It calls:

| Library | Version (measured 2026-12-07) | Source | Used for | Audit / standing |
|---|---|---|---|---|
| OpenSSL (bundled in Node.js) | 3.5.7, Node 24.19.0 | nodejs.org official Windows build | ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-SHA2-128s/256s, X25519, P-384 ECDH (`createECDH('secp384r1')`), Ed25519, AES-256-GCM, SHA-2/3, SHAKE, HKDF, Argon2id | OpenSSL 3.5 is an LTS release; its PQ code is maintained by the OpenSSL project. FIPS-provider validation of the PQ algorithms is not claimed here. |
| liboqs (Open Quantum Safe) | 0.16.0, commit `5a1a854b0dc9f2141bdc771c555ee60c37950183` | built from the official liboqs 0.16.0 tag (tag commit verified before build); the same build UV's messaging app uses | cross-check only (and UVChat's production FFI) | Linux Foundation PQCA project; ML-KEM from mlkem-native, ML-DSA from mldsa-native (formally verified components in parts). Windows test DLL sha256 `acf9cc37dd956e00591fe125c7b1e1b759e1bcf2f2ed5d0d4f00983838da6af3`. |
| X-Wing test vector | draft-connolly-cfrg-xwing-kem-11, Appendix C, vector 1 | ietf.org archive, retrieved 2026-12-07 | KAT for the hybrid KEM | IETF draft (code components under the IETF Trust licence) |
| MLKEM1024-P384 test vectors | draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.3, all 10 vectors | https://www.ietf.org/archive/id/draft-irtf-cfrg-concrete-hybrid-kems-04.txt, retrieved 2026-12-07 | KAT for KEM suite `0x0002` | IRTF/CFRG Internet-Draft, not an RFC; can change before publication (code components under the IETF Trust licence) |

Rust core (`rust/uvpq`, built 2026-12-07 with Rust 1.100.1, `stable-x86_64-pc-windows-gnu`,
installer sha256 verified). Versions pinned with `=` in `Cargo.toml`; exact checksums in `Cargo.lock`
(110 crates in total including the FFI/JNI layer, all from crates.io):

| Crate | Version | Cargo.lock checksum (prefix) | Used for |
|---|---|---|---|
| `ml-kem` | 0.3.4 | `84ca78b66f46050d` | ML-KEM-768 (FIPS 203) inside X-Wing, ML-KEM-1024 inside MLKEM1024-P384 |
| `p384` (features `ecdh`, `alloc`; default features off) | 0.14.0 | `d17b851e6b3e378a` | P-384 group (RandomScalar range check, scalar multiplication, SEC1 encoding) inside MLKEM1024-P384. Added 2026-12-07 with `elliptic-curve` 0.14.3 (`900f37e7e18d74a2`), `primeorder` 0.14.0, `primefield` 0.14.0, `crypto-bigint` 0.7.12, `sec1` 0.8.1, `ff`/`group` 0.14.0. **Audit status: UNVERIFIED.** |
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
projects. `ml-dsa`, `slh-dsa` and `p384` are pre-1.0. UV has **not** verified whether any of them
has had an independent audit; treat that as unknown until checked against the projects'
own audit pages. Correctness here is shown only by our tests: the IETF X-Wing vector, the 10
MLKEM1024-P384 vectors of concrete-hybrid-kems-04 Appendix B.3 (including deterministic encapsulation),
all 20 liboqs 0.16.0 cases (ML-KEM-768/1024 keygen+encaps+decaps, ML-DSA-65/87 keygen+verify,
SLH-DSA verify), every UV-PQ v1 vector, and byte-level interop with the TS reference.

Local build note: on this Windows GNU toolchain (no MinGW assembler) `getrandom` is built with
its documented `windows_legacy` backend (RtlGenRandom), set in `rust/uvpq/.cargo/config.toml`.
That file affects only builds started in that folder; MSVC/Linux/macOS builds use the default.
For `wasm32-unknown-unknown` the same file selects getrandom's documented `custom` backend; UV's hook
(`uvpq-ffi/src/wasm.rs`) calls the host's `crypto.getRandomValues` and fails closed if it is missing.
Android builds use getrandom's default (the `getrandom` syscall) and NDK 27.0.12077973 clang as linker.

Still open: an `aws-lc-rs` backend (the UV Browser already ships it via rustls 0.23.48).

rustls / rustls-webpki post-quantum defaults, from their official release notes (github.com/rustls/rustls/releases
and github.com/rustls/webpki/releases, read 2026-12-29; the release pages show day and month only):
- rustls-webpki 0.103.14: "Support stable ML-DSA" (PR 523) and "Mark ML-DSA algorithms as FIPS submitted" (PR 525).
  "FIPS submitted" is the project's wording, not a validation; UV-PQ makes no FIPS claim from it.
- rustls 0.23.44: ML-DSA certificates enabled by default in the aws-lc-rs provider; the notes add that the public web
  PKI does not support them, private certificate hierarchies can use them. No cargo feature is named for it.
- rustls 0.23.48: the aws-lc-rs provider prefers X25519MLKEM768 regardless of crate features (`prefer-post-quantum`
  is kept for compatibility only). Classical preference: P-384 before X25519 and P-256.
- 0.23.45 to 0.23.47: no change to these defaults in the notes.
Not stated in the notes, so not claimed here: which ML-DSA parameter sets (44/65/87) are accepted, and whether this
covers client certificates. To be measured end to end (rustls client against an ML-DSA LAB server) at the next build.
Rule unchanged: reuse what UV products ship before adding anything; every backend must
pass the same vectors.
