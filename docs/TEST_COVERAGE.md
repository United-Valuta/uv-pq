# UV-PQ test coverage (2026-12-10)

What is tested, against what, and where it runs. "CI" means the public repository's workflows; a row marked
**not run yet** is written and committed but has not had its first run (no local build on the development machine).
Tests are gates, not proof of security; nothing here is a certification or an external audit.

## 1. Official vectors

| Source | Algorithms | Inputs | Runner | Where |
|---|---|---|---|---|
| NIST ACVP (usnistgov/ACVP-Server, pinned commit) | ML-KEM keyGen/encap/decap/ek-dk checks; ML-DSA keyGen/sigGen/sigVer (internal, external mu, pure); SLH-DSA-SHA2-128s/256s keyGen/sigGen/sigVer | valid and invalid (ek/dk checks, sigVer false cases) | `rust/uvpq/examples/acvp.rs` | CI conformance |
| NIST ACVP, same files, against the **shipping** backends (libcrux-ml-kem / libcrux-ml-dsa 0.0.12) | ML-KEM-768/1024 keyGen, encapsulation, decapsulation (incl. modified ciphertexts), ek check; ML-DSA-65/87 keyGen, sigGen pure + internal (deterministic and hedged), sigVer pure + internal | valid and invalid | `rust/uvpq/tests/acvp_shipping.rs` (`--ignored`, needs `UVPQ_ACVP_DIR`) | local 2026-12-27 on Windows, ACVP-Server @ 3adf0837, 390 checked, 0 failed; CI step added to the conformance acvp job 2026-12-29 (first CI run pending); internal-hedged sigGen and internal-valid sigVer now required to be non-empty; skipped and counted: ML-KEM-512, ML-DSA-44, preHash, external mu, dk check (not needed while every decapsulation key is expanded from its seed inside UV-PQ: an invariant, not an accident) |
| RFC 8554 Appendix F (LMS/HSS) | HSS verify, test cases 1 and 2 (H5/W8, H10/W4 + H5/W8); tampering: flipped bytes, wrong message, truncated/extended signature, wrong level count, flipped I, short key, empty signature; H15/H20/H25 refused as unsupported | valid and invalid | `rust/uvpq-pki/tests/rfc8554.rs`, `vectors/rfc8554-appendix-f.json` | local only so far: 2026-12-27 on Windows, 3/3 |
| RFC 9881 Appendix C.3 (X.509, ML-DSA) | self-signed example certificates: ML-DSA-65 and ML-DSA-87 verify, ML-DSA-44 refused as unsupported; wrong-algorithm issuer, trailing/missing bytes, flipped signature byte, every 61st byte flipped; issuer name changed (NameMismatch); issuer keyUsage without keyCertSign (NotACa) | valid and invalid | `rust/uvpq-pki/tests/rfc9881.rs`, `vectors/rfc9881-appendix-c3.json` | local only so far: 2026-12-27 on Windows, 6/6 |
| RFC 10073 Appendix E (composite X.509) | id-MLDSA65-Ed25519-SHA512 self-signed example certificate verifies as end entity, refused as issuer (no cA); flipped ML-DSA and Ed25519 signature bytes refused; algorithm mismatch with an ML-DSA-65 certificate both ways | valid and invalid | `rust/uvpq-pki/tests/rfc9881.rs`, `vectors/rfc10073-mldsa65-ed25519-cert.json` | local only so far: 2026-12-27 on Windows, 1/1 |
| RFC 8554 Appendix F through C ABI and Java | `uvpq_lms_verify_hss` (feature `lms`): valid, flipped, truncated (-2), H15 (-4), NULL; Java `HSS/LMS` Signature: valid, flipped, other message, truncated, H15, bad keys, no signing; cross-check with the JDK SUN `HSS/LMS` verifier | valid and invalid | `rust/uvpq-ffi/tests/lms.rs`, `jvm/src/test/java/com/unitedvaluta/pq/jca/HssLmsTest.java` | local only so far: 2026-12-27 on Windows, Rust 1/1, Java 20 checks, JDK agreed on 2/2 |
| JCA/JCE provider (Java) | KeyPairGenerator/KeyFactory/KEM/Signature for all five suites; JCA and plain-API signatures verify both ways; wrong context, message and signature; foreign-suite, secret-as-public, destroyed and Ed25519 keys refused; KEM round trip, sub-keys, implicit rejection, short ciphertext; X-Wing X.509/PKCS#8 round trip and changed DER headers refused | valid and invalid | `jvm/src/test/java/com/unitedvaluta/pq/jca/UvPqProviderTest.java` | local only so far: 2026-12-27 on Windows, Temurin 21, 102 checks; a mutation run (wrong ciphertext size) fails as expected |
| CBOM framework mapping | handbook weakness score and Table 4.2 level, ECCG ACM v3 status (TLS groups R, ML-KEM hybrid rule, SLH-DSA-128s not agreed, Ed25519 A, unnamed mechanisms get no verdict), EU roadmap property on quantum-vulnerable components, the four references in the metadata | valid | `ts/test/cbom.test.ts` | local 2026-12-27: 9/9 |
| FrodoKEM official KAT (microsoft/PQCrypto-LWEKE @ e1edeb3, `PQCkemKAT_43088_shake.rsp`, 100 entries, salted ISO variant) | FrodoKEM-1344-SHAKE keygen/encaps/decaps with the NIST AES-256 CTR_DRBG | valid | `rust/uvpq/examples/frodo_kat.rs` | CI conformance (job `frodokem-kat`), **not run yet**; KAT 0 pinned in `vectors/` and runs in unit tests |
| C2SP Wycheproof (testvectors_v1, pinned) | ML-KEM-512/768/1024, ML-DSA-44/65/87 | valid / invalid / acceptable | `examples/wycheproof.rs` | CI conformance |
| C2SP Wycheproof | AES-256-GCM, HKDF-SHA-256/384/512, X25519, Ed25519, ECDH P-384 | valid / invalid / acceptable (low-order X25519 points and compressed P-384 refused by design) | `examples/wycheproof_classic.rs` | CI conformance |
| IETF drafts | X-Wing draft-11, MLKEM1024-P384 draft-04, HPKE-PQ-05 | valid | `rust/uvpq/tests/vectors.rs`, TS tests | CI |

ECDSA: UV-PQ does not use ECDSA, so no ECDSA vectors are run.

## 2. Constant time

dudect-style Welch t-test classes 1-13 (`examples/ct_check.rs`, mirror `ts/tools/ct-check.ts`) and Valgrind taint
(`rust/ct-valgrind`, ctgrind method) for every secret path; per-path table and gate status in `SIDE_CHANNELS.md`.
New on 2026-12-10: dudect 11 (0x0004 decapsulation), 12 (ML-DSA signing, INFO), 13 (`ct_eq`); first run 2026-12-27,
locally on Windows x86_64 (Rust 1.101 GNU, release, n = 3000): all classes |t| < 10 (largest 3.39, an AES-GCM
diagnostic line), classes 11 and 13 ok, class 12 informational. Indicative only (laptop, no CPU pinning), not a proof.
Valgrind mode `frodo`: **not run yet** (needs Linux).

## 3. Fuzzing (cargo-fuzz / libFuzzer, `rust/fuzz`, workflow `fuzz.yml`, seeds from `tools/make-fuzz-corpus.py`)

| Target | Input surface |
|---|---|
| `decode_keys`, `unprotect_key` | public/secret key encodings, protected keys |
| `kem_raw`, `kem_frodo` (new) | KEM ciphertexts and keys, incl. 0x0004 implicit rejection |
| `verify_signature` | hybrid signatures |
| `open_envelope`, `open_stream` (new) | envelope v1/v2, STREAM (split-independence, equal to one-shot open) |
| `release_parse` (new) | root sets, bundles, manifests, key statements, verifier state (exact re-encoding) |
| `provenance_verify` (new) | tool-call statements, media manifests, session logs |
| `verify_rotation` (new) | key-rotation statements |
| `diff_mlkem`, `diff_mldsa` | differential against a second backend |

Plus `rust/uvpq/tests/fuzz.rs` / `fuzz_adaptive.rs` (structure-aware, in CI). The Merkle Tree Certificates LAB
implementation and its mutation fuzzer are UV-internal and not part of this repository. New cargo-fuzz targets are **not run yet**.

Property tests (2026-12-27, no extra crate; reproducible from `UVPQ_PROP_SEED`): `rust/uvpq/tests/properties.rs` over
every KEM suite (0x0001-0x0004) and signature suite (0x0101-0x0105): round trip, a flipped bit in ciphertext /
signature / message / context / public key never accepted, wrong lengths refused without a panic, context over 255
bytes refused. `rust/uvpq-ffi/tests/properties.rs` does the same through the C ABI (raw KEM 0x0001/0x0002, opt-in
suites refused; signature objects 0x0101-0x0104) plus NULL pointers: always a negative code, never `UVPQ_ERR_PANIC`.
Run locally on Windows only so far.

## 4. Formal models

ProVerif (`formal/`, `formal.yml` runs `check.sh`) and Kani (`formal/KANI.md`, `kani.yml`).

| Construction | Models |
|---|---|
| KEM combiners 0x0001 X-Wing, 0x0002 MLKEM1024-P384 | `envelope_v2.pvl` with `classical_broken`, `pq_broken`, `all_broken` (sanity: must fail) |
| 0x0003 pure ML-KEM-1024 | `pure_kem.pvl`: intact (secret) / broken (sanity: no backup) — new, **not run yet** |
| 0x0004 FrodoKEM + 0x0002 (universal combiner) | `diverse_kem.pvl`: FrodoKEM broken / 0x0002 broken (both secret), both broken (sanity) — new, **not run yet** |
| Key commitment, STREAM, rewrap, rotation, release k-of-n, provenance, context separation | existing models (see `formal/README.md`) |

Limit: a symbolic model treats each KEM as ideal; it cannot distinguish combiner constructions computationally.

## 5. Differential testing (bit for bit)

| Reference | Algorithms |
|---|---|
| liboqs 0.16.0 | ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-SHA2-128s; FrodoKEM-1344-SHAKE (salted ISO variant, same as UV-PQ) generator and Rust reader (`liboqs_frodokem_crosscheck`) added; **vector file still to be regenerated with a real liboqs build** |
| AWS-LC | ML-KEM-768/1024, ML-DSA-65/87 (both directions) |
| libcrux | ML-KEM-768/1024, ML-DSA-65/87 on three OSes |
| OpenSSL CLI ≥ 3.5 | ML-KEM-768/1024, ML-DSA-65/87 |
| Go crypto/mlkem | ML-KEM-768/1024 |

PQClean is archived upstream and is not used. Not differentially tested: SLH-DSA-256s, the classical halves, and the
hybrid combiners (these have vectors only).

## 6. Parameter levels

Published estimates per parameter set: `docs/PARAMETER_LEVELS.md` (FIPS 204 vs Dilithium v3.1 diffed 2026-12-11; no own estimator run, open measurement item).
