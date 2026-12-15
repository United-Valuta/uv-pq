# What is formally verified in UV-PQ, and what is not (2026-12-11)

This page states the scope of every formal-verification claim UV-PQ makes, in the spirit of mlkem-native's
SOUNDNESS.md. Any statement elsewhere ("verified backend", "proved") means exactly what is written here, nothing
more. Sources: the libcrux 0.0.12 crate READMEs as published on crates.io, and UV-PQ's own `formal/` directory.

## Layer 1: primitives (third-party, proofs by their authors)

| Primitive | Crate (pinned) | What its authors state as formally verified | Not covered by that statement |
|---|---|---|---|
| ML-KEM-768 / ML-KEM-1024 | libcrux-ml-kem 0.0.12 (Cryspen) | Portable and AVX2 code for field arithmetic, NTT polynomial arithmetic, serialization, and the generic high-level algorithms, with hax + F* | NEON (aarch64) code; SHA-3 / SHAKE; the compiler; timing (see below) |
| ML-DSA-65 / ML-DSA-87 | libcrux-ml-dsa 0.0.12 (Cryspen) | Portable and AVX2 code for field arithmetic, NTT polynomial arithmetic and serialization, with hax + F* | The high-level signing and verification algorithms (rejection loop, hint handling); NEON code; SHA-3; timing |
| FrodoKEM-1344-SHAKE | frodo-kem 0.1.0 | none | all |
| SLH-DSA | slh-dsa (RustCrypto) | none | all |
| X25519 / Ed25519 / P-384 | RustCrypto / dalek | none | all |

What a hax/F* proof of this kind gives: the Rust code, translated by hax into F*, is shown to be panic-free and
to compute the same function as a mathematical specification of the algorithm (functional correctness), for the
parts listed. It assumes the hax translation is faithful and the F* specification matches FIPS 203/204.

Platform note. libcrux turns on its NEON code on every aarch64 build and its AVX2 code on every x86_64 build
(build.rs). On aarch64 (Apple silicon, ARM servers, most phones) UV-PQ therefore runs NEON code that is **outside**
the stated verification. Setting `LIBCRUX_DISABLE_SIMD128=1` at build time selects the verified portable code
instead. UV-PQ does not set it in release builds today; the CI workflow `verified-portable` runs the whole
library test suite with SIMD disabled on x86_64 and aarch64, so the verified portable path is tested on both.

Timing. libcrux states constant-time as best effort: it follows constant-time patterns, inspects the generated
assembly, and offers a compile-time secret-independence check for the portable ML-KEM code (feature
`check-secret-independence`). That feature does not compile in libcrux-ml-kem 0.0.12 (its `Kem` trait impl keeps plain
`u8` where libcrux-traits 0.0.10 expects the secret type), so the CI job `verified-portable / secret-independence` is
informational until the next libcrux upgrade. UV-PQ's ct-valgrind taint run covers the shipping libcrux decapsulation
instead (0 errors on x86 and ARM, run 49022510982). Timing is not part of the F* proofs. UV-PQ's own timing evidence is separate:
`ct-valgrind` (secret-taint run) and the dudect-style statistical tests in `ci`.
KyberSlash class (run 49634667470): a disassembly scan finds no hardware divide in any ML-KEM function on x86 or ARM
(gate); the 16 divides on x86 sit in libcrux ML-DSA `samplex4::matrix_flat` (expansion of the public matrix A from rho).
Shipping libcrux ML-DSA-65/87 signing under memcheck (informational): signatures correct and verifying; 32 reported
contexts fall in rejection-loop norm checks, challenge sampling from the published c-tilde and signature encoding,
which FIPS 204 makes public by design; a line-by-line triage is still open.

## Layer 2: UV-PQ's own code (proofs by UV-PQ)

| Property | Tool | Where | Bound / assumption | CI status |
|---|---|---|---|---|
| STREAM nonces injective, `final` bit in the nonce | Kani | `envelope.rs` `chunk_nonce_injective` | all u32 indices | proved |
| Writer and reader agree; truncation and reordering rejected | Kani | `stream_framing`, `stream_truncation_detected`, `stream_reorder_detected` | plaintext ≤ 4 × 64 KiB + 1; ideal AEAD | proved |
| Appending a record rejected | Kani | `writer_last_is_final` + `final_nonce_not_last_rejected` (composition) | same; ≤ 6 records | proved (CI, 2026-12-11) |
| KDF labels separate suites and roles | Kani | `kdf_labels_separated` | all labels in the code | proved |
| Recipient stanza binding injective; X-Wing combiner input layout matches the draft; length checks never panic; decoder panic-free and bounded | Kani | `stanza_binding_injective`, `xwing_*`, `reader_is_panic_free_and_bounded` | bounded inputs as in each harness | running on CI |
| Hybrid KEM combiner (X-Wing shape: KEM 0x0001, 0x0002) is IND-CCA if EITHER ML-KEM is IND-CCA2 OR the classical group is Gap-DH (SHA3-256 as random oracle) | CryptoVerif 2.13 | `formal/cryptoverif/` | ML-KEM binding step machine-checked from LEAK-BIND-K-CT (ePrint 2023/1933; `xwing_pq_broken_bind.ocv`); real X25519 group (cofactor 8, clamping, low-order refusal) in `xwing_pq_broken_x25519.ocv`, CI run 49421428070; P-384 has cofactor 1 | proved (CI, 2026-12-11) |
| Hybrid KEM combiner of KEM 0x0004 (universal combiner) is IND-CCA if EITHER FrodoKEM-1344 OR suite 0x0002 is IND-CCA2 (SHA3-256 as random oracle; no C2PRI needed) | CryptoVerif 2.13 | `formal/cryptoverif/frodo_hybrid_*.ocv` | components abstracted as IND-CCA2 KEMs | proved (CI, 2026-12-11) |
| Combiner and envelope security properties (symbolic model) | ProVerif | `formal/` | Dolev-Yao attacker, perfect primitives | see `formal/` |

Not proved anywhere: the composition of a verified primitive with UV-PQ's glue as one end-to-end theorem; the
the random-oracle domain restriction in `xwing_pq_broken_x25519.ocv` (attacker hash queries outside the X25519
subgroup image never match an honest query; standard, argued in the file header); anything about the hardware, the operating system's randomness, or side channels other
than timing.

## How the two layers meet

UV-PQ calls the primitives only through `src/mlkem_backend.rs` and `src/mldsa_backend.rs`. These wrappers add what
the verified code does not provide (wiping secret keys, FIPS 203 public-key checks, hedged signing randomness) and
are themselves covered by tests, not proofs: the official FIPS 203/204 ACVP vectors (ML-KEM-768/1024 run against
this shipping path), the heap zeroization test over every suite, and the RustCrypto-vs-libcrux differential tests.

### ML-DSA signing memcheck triage (2026-12-15, CI run 49634667470)
- **ARM64 (portable libcrux): 32 contexts.**
  - **27 explained.** They sit at five `sign_internal` call sites and one encoder (`rust/ct-valgrind/triage-mldsa.py`):
    - SampleInBall over the commitment hash, which is public in the returned signature;
    - the four FIPS 204 rejection checks: ‖z‖∞, ‖r0‖∞, ‖c·t0‖∞ and the hint count;
    - the encoding of the public hint.
  - They leak only whether an iteration is rejected, and which coefficient hit the bound, and they match the
    reference implementation's documented behaviour.
  - **5 are open.** They are inside `sign_internal`, but the debug info carries no line number.
- **x86-64 (AVX2 libcrux): no coverage.** Valgrind aborted with "VEX temporary storage exhausted" in the AVX2 norm
  check, so the earlier informational "success" did **not** cover x86 ML-DSA signing.
  - The workflow now runs with `--vex-guest-max-insns=25`.
  - The triage step fails if valgrind produces no reports.
- `test_triage_mldsa.py` (4/4) checks that allowed sites pass and that any other site, or anything outside
  `sign_internal`, is reported as a finding.
- **Rerun 2026-12-15, CI run 49660301380, with `--vex-guest-max-insns=25`:**
  - x86-64 AVX2 now completes. All 74 reports sit at the allowed FIPS 204 sites, 0 findings.
  - ARM64 is unchanged: 27 allowed, 5 open (no line info).
