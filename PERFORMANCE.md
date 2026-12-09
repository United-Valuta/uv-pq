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

## Switching the production backend: not done
UV-PQ still runs RustCrypto in production. Switching (or adding libcrux behind a feature) changes the
code that holds secrets, so it waits for: (1) measured numbers from `bench.yml` showing a gain that matters
for a UV product; (2) the constant-time run (`ct-valgrind`) and Wycheproof/ACVP runs passing on that
backend; (3) a decision recorded in CHANGELOG. Until then this is an open item, not a feature.
