# UV-PQ performance

Status 2026-12-09: **no numbers published.** Numbers appear only as measured by `bench.yml` on a named CI
runner at a named commit (job summary + artifact). Nothing here is an estimate or a vendor figure.

## What is measured
* `rust/uvpq/tests/perf.rs`: end to end per suite: KEM keygen, seal and open of 1 KiB to one recipient
  (0x0001, 0x0002, 0x0003); sign and verify (0x0101, 0x0102, 0x0103, 0x0105). Medians.
* `rust/difftest-libcrux/tests/bench.rs`: raw ML-KEM-768/1024 and ML-DSA-65/87 keygen / encaps / decaps /
  sign / verify, UV-PQ's backend (RustCrypto, portable Rust) next to libcrux (Cryspen), which selects
  AVX2 (x86-64) or NEON (arm64) code at run time. Results are asserted byte-identical in the same run.
* Runners: x86-64 and arm64 GitHub-hosted Linux. Shared runners are noisy; compare medians from one run only.

## Optimized code: the rule
Only existing optimized implementations from established projects, never hand-written vector code in
UV-PQ. The candidate is libcrux (ML-KEM and ML-DSA; arithmetic, NTT and serialization formally verified
with hax/F* per Cryspen's publications). It is already a byte-for-byte test oracle (`difftest-libcrux`).
libcrux has not been externally audited as far as checked here; "verified" refers to Cryspen's proofs.

## Switching the production backend: done (2026-12-11)
Since 0.1.0-preview.9 (commits 8060ed66, 4727e27b) UV-PQ runs ML-KEM-768/1024 on libcrux-ml-kem 0.0.12 and
ML-DSA-65/87 on libcrux-ml-dsa 0.0.12 (scope of the proofs: `docs/VERIFICATION_SCOPE.md`). The conditions
above were checked on CI before the switch was counted as done: ct-valgrind, NIST ACVP (ML-KEM keyGen 75, encapDecap 165 + 261 cases, each
required to agree on RustCrypto and on the shipping libcrux path; conformance run 48721030399), the zeroization test over every suite and the differential tests are green on the
switched code (public commits 149667c, 5ae0ff4). RustCrypto stays in the tree as a differential reference.

### Measured gain (bench workflow, 2026-12-11)
Same run, same machine, median µs over 300 repetitions (`rust/difftest-libcrux/tests/bench.rs`). Hosted GitHub
runners, so absolute numbers vary between runs; the ratio within one run is the meaningful figure.

| Operation | x86_64 Intel Xeon 6975P-C: RustCrypto / libcrux | ratio | aarch64 Neoverse-N2: RustCrypto / libcrux | ratio |
|---|---|---|---|---|
| ML-KEM-768 keygen | 53.0 / 20.2 | 2.62x | 57.7 / 33.0 | 1.75x |
| ML-KEM-768 encaps | 55.3 / 18.3 | 3.02x | 60.8 / 34.3 | 1.77x |
| ML-KEM-768 decaps | 78.1 / 18.7 | 4.18x | 82.6 / 36.8 | 2.24x |
| ML-KEM-1024 keygen | 79.4 / 26.3 | 3.01x | 87.3 / 44.5 | 1.96x |
| ML-KEM-1024 encaps | 80.8 / 25.4 | 3.18x | 90.0 / 46.2 | 1.95x |
| ML-KEM-1024 decaps | 108.2 / 27.5 | 3.93x | 117.9 / 49.6 | 2.38x |
| ML-DSA-65 keygen | 195.4 / 56.8 | 3.44x | 305.4 / 109.6 | 2.79x |
| ML-DSA-65 sign | 182.1 / 69.3 | 2.63x | 266.3 / 148.5 | 1.79x |
| ML-DSA-65 verify | 73.3 / 61.5 | 1.19x | 104.4 / 109.6 | **0.95x (slower)** |
| ML-DSA-87 keygen | 319.8 / 93.8 | 3.41x | 497.5 / 179.8 | 2.77x |
| ML-DSA-87 sign | 803.0 / 195.3 | 4.11x | 1176.3 / 435.6 | 2.70x |
| ML-DSA-87 verify | 108.3 / 96.2 | 1.13x | 153.3 / 179.7 | **0.85x (slower)** |

The run before the switch (dd7f9ae) gave the same picture on an AMD EPYC 9V74 (2.9x-6.2x faster, ML-DSA verify
1.7x-1.9x) and a Neoverse-V3 (1.4x-2.5x faster; ML-DSA verify 0.72x-0.82x, i.e. slower). So on ARM, ML-DSA
verification is 5-28 % slower with libcrux; every other operation is faster on both architectures.

The end-to-end suite timings (`tests/perf.rs`, ms per operation including the classical half, KDF and AEAD) are in
the workflow artifacts. They are not compared before/after here: the two runs landed on different CPU models
(AMD EPYC 9V74 vs Intel Xeon 6975P-C on x86_64, Neoverse-V3 vs N2 on aarch64), which would mix the backend change
with the hardware change.
