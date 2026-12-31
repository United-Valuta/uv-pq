# Verification boundary of the UV-PQ Rust core

Status 2026-12-24. This file says, per part of `rust/uvpq/src`, which of exactly four labels applies. A label is
about the named property only, never about the whole crate. The word "verified" never stands alone. Nothing here is
a certification, a validation or an audit.

- **formally verified (code)**: a machine-checked artefact checks the Rust code itself, and CI re-runs it. Here that
  is Kani, so it holds only within the bounds named in formal/KANI.md.
- **model verified (design)**: ProVerif or CryptoVerif checks a model of the protocol, not the Rust code. The model
  is named. Gap to the code: that the code follows the model is only tested (vectors, round-trips, negative tests).
- **tested**: covered by the named tests, vectors or differential runs only. Tests can miss inputs.
- **assumed**: we rely on a third party's work and do not re-check it. The source of the claim is named.

What none of the four covers is said in the row ("not covered").

## Per part

| Part (file) | Property | Label | Artefact or source |
|---|---|---|---|
| ML-KEM-768/1024 arithmetic (`mlkem_backend.rs` -> libcrux-ml-kem 0.0.12) | field arithmetic, NTT, serialization, generic high-level algorithms correct | **assumed** | libcrux README "Verification" and `proofs/verification_status.md` in the crate (hax + F*, by Cryspen); not re-run by UV-PQ |
| ML-DSA-65/87 arithmetic (`mldsa_backend.rs` -> libcrux-ml-dsa 0.0.12) | field arithmetic, NTT, serialization correct | **assumed** | libcrux-ml-dsa README; the high-level sign/verify algorithms are NOT covered by that statement |
| ML-KEM / ML-DSA as used | output equals FIPS 203/204 | **tested** | FIPS KATs, ACVP vectors (`acvp-wrapper`), Wycheproof, byte-for-byte difftest against RustCrypto (`difftest-libcrux`) and AWS-LC (`difftest-awslc`) |
| SLH-DSA (`sig.rs` -> RustCrypto slh-dsa 0.2.0) | FIPS 205 | **tested** | KATs; redundant signing + verify-after-sign as fault checks (SPEC §5.2.1) |
| X25519, Ed25519, P-384, AES-GCM, HKDF, SHA-2/3 (RustCrypto, dalek) | primitive correctness | **assumed** + **tested** | upstream crates (PROVENANCE.md); vectors in `tests/vectors.rs` |
| X-Wing combiner input (`kem.rs`) | preimage is exactly `ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label` (draft-11 §5.3) | **formally verified** (code, bounded) | Kani `xwing_combine_preimage_matches_draft` (all 32-byte inputs) |
| Hybrid KEM combiners (`kem.rs`, `mlkem1024_p384.rs`, `frodo1344_mlkem1024_p384.rs`) | payload stays secret if either component holds | **model verified** (design; gap: code conformance tested) | ProVerif `envelope_v2.pvl`, `diverse_kem.pvl` (formal/README.md table); CryptoVerif X-Wing and Frodo hybrid models (`formal/cryptoverif`) with their stated assumptions |
| Strict decoder (`encoding.rs`) | never panics, never reads past input | **formally verified** (code, bounded) | Kani `reader_is_panic_free_and_bounded` (bounds in formal/KANI.md) |
| Envelope STREAM framing (`envelope.rs`) | nonce injective; truncation, extension, reorder rejected | **formally verified** (code, bounded) + **model verified** (design; gap: code conformance tested) | Kani harnesses in formal/KANI.md; ProVerif `stream.pvl` |
| Envelope key commitment and rewrap (`envelope.rs`) | v2 commitment stops the two-DEK attack; rewrap migrates only committed DEKs | **model verified** (design; gap: code conformance tested) | ProVerif `keycommit_v2.pv`, `rewrap_spec.pv` with sanity checks |
| Context separation (`objects.rs`) | public sign API refuses reserved contexts | **model verified** (design; gap: code conformance tested) + **tested** | ProVerif `contexts_spec.pv`; `tests/hardening.rs` |
| Key rotation, release quorum (`keys.rs`, `release.rs`) | as in formal/README.md | **model verified** (design; gap: code conformance tested) | ProVerif rotation and release models |
| Suite revocation (`release.rs`, `verify_revocation`) | quorum, anti-rollback, equivocation, no un-revoke, restore only under a newer root set (R8-9), a fresh install takes the latest statement as its state and release verification refuses an empty state (R8-13), a newer root set only through signed updates (R8-14), reserve root suite 0x0102 activated only by a revocation of 0x0104 signed by both quorums (R8 item 3), canonical bytes; same result as TypeScript and the C ABI | **tested** | 45 cross-implementation vectors (`vectors/uvpq-suite-revocation-vectors.json`, `tests/revocation.rs`); no model covers it |
| Fault checks (`objects.rs`, `sig.rs`) | verify-after-sign, double PQ verify, hedged signing, SLH-DSA redundant signing | **tested** | `tests/hardening.rs` (R-01, T-HEDGE-1, T-VAS-SLH), `sig::verify_twice_tests` |
| Constant time of our own code paths | no secret-dependent branches or divides found | **tested** | ct-valgrind taint runs and the T-NODIV scan (`ct-valgrind.yml`); dudect classes (SIDE_CHANNELS.md) |
| Zeroization | secrets wiped on drop in our own buffers | **tested** | `tests/zeroize_heap.rs`, `zeroize-gate`; copies on library stack frames: not covered |
| Self-tests (`selftest.rs`) | power-on KATs and pairwise tests | **tested** | `tests/selftest.rs` |
| Everything else in `rust/uvpq/src` | | **tested** | unit and integration tests |

## Escape hatches: the gate

`tools/boundary_gate.py` counts, per file of production code in `rust/uvpq/src` (test and Kani modules excluded),
`unsafe`, `.unwrap()`, `.expect(`, `panic!`-family macros and `admit`/`assume` calls. It counts tokens in our own
source text only: no macro expansion and no dependencies, so `unsafe` inside a dependency or a macro is not seen. The counts are committed in
`formal/boundary-baseline.json`. CI fails when any count rises; lowering is always allowed. Self-test with negative
controls: `tools/test_boundary_gate.py`.

Baseline 2026-12-24: `unsafe` 0, `unwrap` 32, `expect` 21, `panic` 0, `admit`/`assume` 0. Most `unwrap`/`expect`
calls convert fixed-length slices after an explicit length check; each is a reviewed exception, not a proof.
Reducing them is open work.

## Exposure to the reported AI-found weakness in elliptic-curve cryptography (status 2026-12-24)

What is reported (attributed; not confirmed by us): BleepingComputer reports that Anthropic and OpenAI confirmed
flaws found in cryptography that secures the internet. Science News reports that AI found a weakness in internet
security. IANS reports a possible weakness in elliptic-curve cryptography. These reports are **unconfirmed**: on
2026-12-24 we found no primary cryptographic write-up and no public exploit. Microsoft's
security blog reports that it moved its post-quantum target for critical products to the end of 2027, hybrid.
The Assurance Lab did not read these sources. Nothing below assumes the claim is true or false.

| Suite | Classical part | Lattice / code / hash part | If ALL elliptic curves fall |
|---|---|---|---|
| KEM 0x0001 X-Wing | X25519 | ML-KEM-768 | payload stays secret while ML-KEM-768 holds (ProVerif `classical_broken`; CryptoVerif `xwing_classical_broken`) |
| KEM 0x0002 MLKEM1024-P384 | P-384 | ML-KEM-1024 | same rule, ML-KEM-1024 |
| KEM 0x0003 ML-KEM-1024 | none | ML-KEM-1024 | not affected (no curve) |
| KEM 0x0004 FrodoKEM-1344 + 0x0002 | P-384 | FrodoKEM-1344 (unstructured LWE) and ML-KEM-1024 | two PQ parts of different structure remain (unstructured LWE vs module-LWE), both lattice-based (`diverse_kem.pvl`) |
| SIG 0x0101 / 0x0102 | Ed25519 | ML-DSA-65 / -87 | forgery needs ML-DSA too (the verifier checks both parts; ProVerif `classical_broken`) |
| SIG 0x0103 / 0x0104 | Ed25519 | SLH-DSA-SHA2-128s / -256s (hash-based) | forgery needs SLH-DSA too |
| SIG 0x0105 ML-DSA-87 | none | ML-DSA-87 | not affected |
| Composite ML-DSA-65 + Ed25519 | Ed25519 | ML-DSA-65 | forgery needs ML-DSA too |

What changes for us if an elliptic-curve break is confirmed: no suite's secrecy or authenticity rests on a curve
alone, so no stored data or signature becomes readable or forgeable from that break alone. The classical part then
adds nothing, and the suite's strength is that of its PQ part. Rule kept: every default suite is hybrid; the pure-PQ
suites 0x0003 and 0x0105 are for profiles that ask for them. The swap path for a broken part is the signed suite
revocation (CRYPTO_AGILITY_RUNBOOK.md section F, 72-hour drill). Not covered here: P-256 inside WebAuthn passkeys
and TLS certificates outside UV-PQ (inventory lane).

Sources (read 2026-12-24): sciencenews.org "AI found a weakness in internet security"; ians.com "AI Finds Possible
Weakness in Elliptic Curve Cryptography"; bleepingcomputer.com
"Anthropic, OpenAI confirm flaws in cryptography securing the internet"; microsoft.com security blog (Microsoft
target for PQC in critical products moved to end of 2027, hybrid).
