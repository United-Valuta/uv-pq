# UV-PQ side channels: every secret path and how it is checked

Status 2026-12-09. "Checked" means a CI job exists for it; the jobs added on 2026-12-09 have not yet run
(nothing is pushed), so their results are **not yet known**. Software timing only: power, EM and fault
attacks on the device are out of scope (THREAT_MODEL.md) and no check here addresses them.

## Constant time (Valgrind taint, ctgrind method; `rust/ct-valgrind`, `ct-valgrind.yml`)

| Secret path | Where in UV-PQ | Check | Gate |
|---|---|---|---|
| ML-KEM-768 / 1024 decapsulation, incl. implicit rejection | X-Wing, ML-KEM-1024+P-384, pure ML-KEM-1024 | taint on expanded key (rho declassified) | yes |
| X25519 | X-Wing classical half | taint on scalar | yes |
| P-384 ECDH | ML-KEM-1024+P-384 classical half | taint on scalar | yes |
| Ed25519 signing | every hybrid signature suite | taint on signing key | yes |
| AES-256-GCM encryption | payload, stanza wrap, KEK protection | taint on key and plaintext | yes |
| AES-256-GCM decryption, valid and forged tag | open, stanza unwrap, KEK unprotect | taint on key (added 2026-12-09), mode `aesgcm-open` | informational: the library branches on the tag-check result, which this method reports although success/failure is public (first CI run 2026-12-09) |
| HKDF-SHA-512 | payload key, KEK, commitment | taint on IKM | yes |
| SHA3-256 over shared secrets | X-Wing / ML-KEM-1024+P-384 combiners | taint on input (added 2026-12-09) | yes |
| Equality on secrets (`subtle`) | key-commitment check (`primitives::ct_eq`) | taint on both sides (added 2026-12-09) | yes |
| Portable AES / POLYVAL (no AES-NI / PMULL) | WASM and older CPUs | same run with `aes_backend="soft"` | yes |
| Compiler variation | all of the above | opt-levels 3, 2, 1, s; x86-64 and arm64 | yes |
| ML-DSA-65 signing | PQ half of 0x0101 (0x0102 is the same code) | taint on expanded key (added 2026-12-09) | **no**: the FIPS 204 rejection checks branch on secret-derived values by design; the log is kept, any report outside those checks is a finding |
| SLH-DSA signing | 0x0103 / 0x0104, release roots | taint on sk_seed | **no**: public tree roots derive from sk_seed (method limit, see `slh()`) |
| FrodoKEM-1344-SHAKE decapsulation, valid and implicit rejection | PQ half of 0x0004 | taint on s and S^T (pk, pkh declassified), mode `frodo` (added 2026-12-10) | informational until a first clean CI run; any report in the re-encryption comparison or the k'/s selection is a finding for frodo-kem. Key generation not covered (derives public b from S by design) |
| Argon2id | passphrase protection | none | Argon2id's second half uses data-dependent addressing by design (RFC 9106); the passphrase protector is for at-rest keys, not for online oracles |
| Key generation from seeds | all suites | none | derives public values from the seed; outside-in taint cannot separate them |
| Negative control | | a deliberate leak must be reported | yes |

Also: `ci` runs a dudect-style timing test (informational, noisy on shared runners). Classes (`rust/uvpq/examples/ct_check.rs`): 1-10 as listed in the file; 11 = 0x0004 decapsulation, valid vs FrodoKEM-invalid ciphertext, same key; 12 = ML-DSA-65 signing, two fixed messages (INFO only: the FIPS 204 rejection-loop count is public, permitted variable time); 13 = `primitives::ct_eq`, equal vs first byte different (classes 11-13 added 2026-12-10).

## Known backend issues tracked (an internal research note of 2026-12-09)

- RustCrypto **ml-kem 0.3.5 and 0.3.7** fix timing leaks found on Cortex-M3 and RV32I targets. UV-PQ pins
  0.3.4. UV-PQ does not build for those targets; whether the same code paths matter on WASM is **unknown**.
  The upgrade is prepared as an open item (it needs a lockfile refresh and a full lab run in CI).
- KyberSlash-class (secret-dependent division) is covered by the ML-KEM taint run above on the targets UV-PQ
  ships (x86-64, arm64); it is not evidence for other targets.

## Physical attacks on ML-DSA signing (2026 literature)

Published 2026 work shows power/EM and fault attacks on ML-DSA signing: a single fault on the challenge sampling of
*deterministic* ML-DSA (IACR ePrint 2026/1344), fault paths through rejection sampling (2026/2567), key recovery from a
few power traces including against first-order masking (2026/1904), and leakage from rejected iterations, also in
hedged mode (2026/056). UV-PQ signs in hedged mode and checks every signature against the public key before
releasing it, which addresses the deterministic single-fault class. It does not mask its arithmetic and makes no
claim against power, EM or fault attacks by someone with physical access to the signing device; keys that need that
protection belong in a signer built for it.

## Zeroization (`rust/uvpq/tests/zeroize_heap.rs`, runs in `ci`)

A test-only global allocator inspects every heap block freed while the check is armed. The test decodes
secret keys, opens a vector envelope, seals and opens a signed envelope, signs, protects and unprotects a key,
drops everything, and requires that **no freed heap block still contains any of the three seeds**
(ML-KEM seed, ML-DSA xi, Ed25519 seed). A positive control (a plain `Vec` dropped without zeroizing) must be
caught, which proves the inspector works.

Since 2026-12-11 the check is structural: `every_suite_leaves_no_secret_on_the_heap` repeats it for every
implemented KEM and signature suite (decode, use, drop), and `tools/zeroize-gate.py` (CI `zeroize-gate`) fails if a
primitive crate loses its `zeroize` feature or a libcrux key type is used outside the wrappers that wipe it.

Not covered: stack copies and registers, memory paged to disk, core dumps, other processes. Secret key
objects are `Zeroizing`; that removes heap copies on drop, nothing more.

**Finding (CI, 2026-12-11, first run of this test):** 4 freed heap blocks still held the ML-DSA seed xi, on all four CI platforms. Cause: `ml-kem`, `ml-dsa` and `slh-dsa` wipe secret state on drop only with their `zeroize` feature, which UV-PQ did not enable; `ml-dsa` 0.1.2 `SigningKey::from_seed` keeps a boxed copy of xi (and the expanded key s1, s2, t0 was not wiped either). Fix: the `zeroize` feature is enabled for all three in `uvpq` and `ct-valgrind` (Cargo.toml). Status: fix written, the CI run that confirms it is pending. `frodo-kem` 0.1.0 needs no feature: its `DecryptionKey` and `SharedSecret` are `ZeroizeOnDrop` unconditionally (src/hazmat/models.rs), and key generation wipes its seed buffers (src/hazmat/traits.rs). The heap test does not exercise suite 0x0004 yet.
