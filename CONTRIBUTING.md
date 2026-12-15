# Contributing to UV-PQ

Thank you for helping. UV-PQ is cryptographic infrastructure, so the bar is correctness before features.

## Ground rules
- **No new primitives.** UV-PQ only composes standardised algorithms (NIST FIPS 203/204/205 and the classical
  components named in SPEC.md) from maintained upstream implementations. Pull requests that add a home-made primitive,
  mode or parameter set are declined.
- **Every behaviour change needs a test**: a vector, a negative test, or a formal-model scenario. Wire-format changes
  need new test vectors in `vectors/` and a SPEC.md update.
- **No claims without evidence.** Documentation must not call UV-PQ "quantum-proof", "unbreakable", "certified",
  "validated" or "audited". It may say what the CI shows, with the run that shows it.
- **Security issues are not pull requests or public issues.** See [SECURITY.md](SECURITY.md).

## Workflow
1. Open an issue first for anything larger than a fix, so the design can be discussed.
2. Keep pull requests small and focused. Explain the threat or bug, and how the test proves the fix.
3. CI must be green. That includes the vector, Wycheproof, ACVP, fuzz, constant-time, zeroization, formal-model and
   supply-chain checks, as listed in `.github/workflows/`.
4. By contributing you agree that your contribution is licensed under Apache-2.0 OR MIT (see LICENSE and LICENSE-MIT), with no
   additional terms (the inbound = outbound rule of Apache-2.0 §5).

## Local checks
- TypeScript reference: `cd ts && npm ci && npm test`
- Rust: `cd rust && cargo test`
- Vectors and formal models run in CI; see `formal/README.md` and `vectors/README.md`.
