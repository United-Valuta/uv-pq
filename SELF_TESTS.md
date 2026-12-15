# UV-PQ self-tests (FIPS 140-3 readiness)

Status: draft, 2026-12-09, toward 0.1.0-preview.10. UV-PQ is **not** a FIPS 140-3 validated module. This file
describes readiness work for a future validation; validation itself needs an accredited lab and CMVP review
(not started, maintainer decision).

## Pre-operational / power-on: cryptographic algorithm self-tests (CASTs)
`uvpq::selftest::ensure()` runs once per process; the C ABI runs it before every call (`guard()` in
`rust/uvpq-ffi/src/lib.rs`), which covers the Dart, JVM/Android (JNI) and WASM bindings. If any test fails the
module enters a permanent error state: every later call returns `UVPQ_ERR_BACKEND` and no key, ciphertext or
signature is produced. `uvpq_selftest()` / `selftest::run()` repeat the tests on demand.

| Algorithm | Test | Standard |
|---|---|---|
| SHA3-256, SHA-512, SHAKE256 | digest / XOF output KAT | FIPS 202, FIPS 180-4 |
| HKDF-SHA-512 | 64-byte OKM KAT | SP 800-56C r2 (RFC 5869) |
| AES-256-GCM | encrypt KAT, decrypt KAT, corrupted tag refused | SP 800-38D |
| ML-KEM-768, ML-KEM-1024 | KeyGen from (d‖z) KAT, Decaps KAT, implicit rejection (corrupted ciphertext gives SHAKE256(z‖c), FIPS 203 Alg. 18; exercises z, added 2026-12-09) | FIPS 203 |
| ML-DSA-65, ML-DSA-87 | KeyGen from ξ KAT, Verify KAT, changed message refused | FIPS 204 |
| SLH-DSA-SHA2-128s, -256s | Verify KAT | FIPS 205 |
| Ed25519 | KeyGen KAT, Sign KAT (deterministic), Verify | FIPS 186-5 |
| X25519 | shared secret KAT | (not FIPS-approved; see the security policy) |
| P-384 ECDH | shared secret KAT | SP 800-56A r3 |

Known answers: `rust/uvpq/src/selftest_kat.bin` (53 records), computed by OpenSSL 3.5 with
`ts/tools/gen-selftest-kats.ts`, so the RustCrypto backend is checked against an independent implementation.
`ts/test/selftest-kat.test.ts` re-checks the file against OpenSSL; `rust/uvpq/tests/selftest.rs` proves that
corrupting **any** of the 53 records makes the self-test fail.

## Conditional: pairwise consistency tests (PCT)
Every key generated through `generate_kem_key_suite` / `generate_sig_key` (and so through every binding) is
tested before it is returned: KEM keys encapsulate and decapsulate, signature keys sign and verify a fixed
message. A failing key is never returned. SLH-DSA keys skip the signing PCT (one signature costs seconds);
they are re-derived on import (PK.root check) and every SLH-DSA signature is computed twice and compared
(SPEC §5.2.1). Every signature is also verified before release (verify-after-sign, SPEC §5.2.1).

## Gaps (must be closed before a validation)
1. **Software integrity test**: no pre-operational check of the module binary (HMAC or signature over the
   library) yet.
2. **ML-DSA and SLH-DSA signing CASTs**: only verification KATs; a deterministic-signing KAT needs a
   deterministic signing path in the backend.
3. **Random bits**: the module takes randomness from the OS (`getrandom`), not from an SP 800-90A DRBG with an
   SP 800-90B entropy source inside the boundary.
4. **TypeScript**: the TS reference relies on OpenSSL and is not a module candidate; it has no self-tests.
