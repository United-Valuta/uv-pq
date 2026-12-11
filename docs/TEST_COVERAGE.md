# UV-PQ test coverage (2026-12-10)

What is tested, against what, and where it runs. "CI" means the public repository's workflows; a row marked
**not run yet** is written and committed but has not had its first run (no local build on the development machine).
Tests are gates, not proof of security; nothing here is a certification or an external audit.

## 1. Official vectors

| Source | Algorithms | Inputs | Runner | Where |
|---|---|---|---|---|
| NIST ACVP (usnistgov/ACVP-Server, pinned commit) | ML-KEM keyGen/encap/decap/ek-dk checks; ML-DSA keyGen/sigGen/sigVer (internal, external mu, pure); SLH-DSA-SHA2-128s/256s keyGen/sigGen/sigVer | valid and invalid (ek/dk checks, sigVer false cases) | `rust/uvpq/examples/acvp.rs` | CI conformance |
| FrodoKEM official KAT (microsoft/PQCrypto-LWEKE @ e1edeb3, `PQCkemKAT_43088_shake.rsp`, 100 entries, salted ISO variant) | FrodoKEM-1344-SHAKE keygen/encaps/decaps with the NIST AES-256 CTR_DRBG | valid | `rust/uvpq/examples/frodo_kat.rs` | CI conformance (job `frodokem-kat`), **not run yet**; KAT 0 pinned in `vectors/` and runs in unit tests |
| C2SP Wycheproof (testvectors_v1, pinned) | ML-KEM-512/768/1024, ML-DSA-44/65/87 | valid / invalid / acceptable | `examples/wycheproof.rs` | CI conformance |
| C2SP Wycheproof | AES-256-GCM, HKDF-SHA-256/384/512, X25519, Ed25519, ECDH P-384 | valid / invalid / acceptable (low-order X25519 points and compressed P-384 refused by design) | `examples/wycheproof_classic.rs` | CI conformance |
| IETF drafts | X-Wing draft-11, MLKEM1024-P384 draft-04, HPKE-PQ-05 | valid | `rust/uvpq/tests/vectors.rs`, TS tests | CI |

ECDSA: UV-PQ does not use ECDSA, so no ECDSA vectors are run.

## 2. Constant time

dudect-style Welch t-test classes 1-13 (`examples/ct_check.rs`, mirror `ts/tools/ct-check.ts`) and Valgrind taint
(`rust/ct-valgrind`, ctgrind method) for every secret path; per-path table and gate status in `SIDE_CHANNELS.md`.
New on 2026-12-10, **not run yet**: dudect 11 (0x0004 decapsulation), 12 (ML-DSA signing, INFO), 13 (`ct_eq`);
Valgrind mode `frodo`.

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
