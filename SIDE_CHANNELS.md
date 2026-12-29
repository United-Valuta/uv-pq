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
| P-256 ECDH | SecP256r1MLKEM768 classical half (TLS hybrid, OpenSSL provider) | taint on scalar | yes, added 2026-12-29 (assurance CT-1); first CI run pending |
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

Since 2026-12-29 the same check also runs at the C ABI boundary (`rust/uvpq-ffi/tests/zeroize_heap.rs`, in `ci` via
`cargo test --workspace`): raw KEM seeds (generate_raw, derand, encapsulate, decapsulate) and secret key objects
(public_key, seal with a signer, open, sign, protect_kek) cross the ABI, and the library's secret `UvpqBuf`s are
released with `uvpq_buf_free` inside the armed window; one secret-returning call (unprotect_kek) runs inside it too.
Needles: the serialized seeds, the raw KEM seed, the KEM shared secret and a random KEK; expanded keys and content
keys are not needles (out of scope, as in the `uvpq` test). Its positive control drops a secret buffer without
`uvpq_buf_free` and must be caught. `give` now hands out an exact-size copy and wipes the source Vec (a realloc in
`into_boxed_slice` could have freed an unwiped copy; assurance R6-2). Status: written, the first run is pending.

The PKCS #11 module has the same check (`mod heap` in `rust/uvpq-pkcs11/src/tests.rs`): private-key seeds and the
ML-KEM shared secret are needles; inside the window the token signs, verifies, decapsulates, returns the seed and the
secret through C_GetAttributeValue, destroys objects and is finalized. Positive control: the seed read back into a
plain Vec and dropped must be caught. Status: written, the first run is pending.

The OpenSSL provider has the same check (`mod heap` in the tests of `rust/uvpq-ossl-provider/src/lib.rs`): per TLS group
the client key's secret and the shared secret are needles; key generation and the server's encapsulation run under
the quarantine, then, armed, the client decapsulates and both keys are freed through the dispatch functions. Positive
controls for both paths. Status: written, the first run is pending.

In the boundary tests, key generation and encapsulation (where the seeds and shared secrets come into being) run under
a quarantine: the allocator parks every block freed there in a fixed array instead of freeing it, scans the parked
blocks once the needles are known, then frees them. An overflow of the array fails the test (assurance R7-1). Its own
positive control frees an unwiped secret under quarantine and requires the scan to find it (R8-1).

Not covered: stack copies and registers, memory paged to disk, core dumps, other processes. Secret key
objects are `Zeroizing`; that removes heap copies on drop, nothing more.

**Finding (CI, 2026-12-11, first run of this test):** 4 freed heap blocks still held the ML-DSA seed xi, on all four CI platforms. Cause: `ml-kem`, `ml-dsa` and `slh-dsa` wipe secret state on drop only with their `zeroize` feature, which UV-PQ did not enable; `ml-dsa` 0.1.2 `SigningKey::from_seed` keeps a boxed copy of xi (and the expanded key s1, s2, t0 was not wiped either). Fix: the `zeroize` feature is enabled for all three in `uvpq` and `ct-valgrind` (Cargo.toml). Status: fix written, the CI run that confirms it is pending. `frodo-kem` 0.1.0 needs no feature: its `DecryptionKey` and `SharedSecret` are `ZeroizeOnDrop` unconditionally (src/hazmat/models.rs), and key generation wipes its seed buffers (src/hazmat/traits.rs). The heap test does not exercise suite 0x0004 yet.

## 2026 university literature round: what it asks and where UV-PQ stands (2026-12-23)

Software checks only; no claim of protection against power, EM or physical fault attacks on any device.

| Literature | What it needs | Status in UV-PQ |
|---|---|---|
| ML-KEM decryption-failure oracle (Lund, USENIX Security 2026: full ML-KEM-768 key from about 2,950 oracle queries); KyberSlash (TCHES 2025); clangover (compiler-induced branch) | constant-time FO re-encryption and comparison; no division on secret values; a check on the COMPILED binary per compiler flag and target; ephemeral or rotated KEM keys; rate-limiting of failed decapsulations where a server decapsulates | ct-valgrind taint on decapsulation incl. implicit rejection, opt-levels 3/2/1/s on x86-64 and arm64 (gates); `kyberslash-scan.sh` now runs at every opt-level and target and has a negative control that must find a deliberate divide (T-NODIV, block C); `ts/test/sidechannel.test.ts` T-FO-FULLCMP checks the rejection value at every ciphertext byte. Key rotation and failure rate-limiting are DEPLOYMENT rules, not library code: a server that decapsulates attacker-chosen ciphertexts with a long-term key should rotate that key and limit failed opens per sender (see CRYPTO_AGILITY_RUNBOOK.md) |
| ML-DSA timing leak (ePrint 2026/2091); rejection-loop leak (2026/056: hedged signing is no side-channel protection); one fault in verify lets a forgery pass (2025/2029); Rowhammer (Achilles, USENIX Security 2025) | verify-after-sign before release; a double check in verify; no power/EM claim | verify-after-sign on every signature (R-01, T-VAS-SLH); the TypeScript library runs the PQ verification twice and both runs must accept (T-VERIFY-2, block C; the Rust core: open item); ML-DSA signing taint is informational because the FIPS 204 rejection branches are public by design |
| SLH-DSA forgery by Rowhammer (SLasH-DSA, arXiv 2509.13048) | verify-after-sign; sign only on hosts with ECC memory | verify-after-sign refuses a signature that fails against the stored public key (T-VAS-SLH). Operational rule: SLH-DSA release and root signing keys sign only on hosts with ECC memory; UV-PQ cannot check this itself |
| Formally verified cores | build on mlkem-native / mldsa-native / libcrux; keep own code to API, combiner, serialization | the Rust core ships ML-KEM on libcrux (verified portable code is gated in `verified-portable.yml`); the TypeScript library uses OpenSSL >= 3.5. UV-PQ implements no primitive itself: it adds the hybrid combiners, the envelope format and the serialization |
| NIST ACVP vectors on every backend | the shipped backend, not only a reference | Rust backends: `conformance.yml` job `acvp`; TypeScript backend (node:crypto over OpenSSL): job `acvp-ts` (block C; ML-KEM keyGen/decapsulation, ML-DSA keyGen/sigVer, SLH-DSA sigVer; node:crypto has no derandomised encapsulation or signing, those run in the Rust job) |
