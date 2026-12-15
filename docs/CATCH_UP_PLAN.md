# UV-PQ maturity catch-up plan (2026-12-11)

Source of the priorities: `docs/PEER_COMPARISON.md` (13 peers, read 2026-12-11) and the maintainer decision of
2026-12-11 "verified backends instead of reinventing; Kani only on our own glue; structural zeroization; honest
benchmarks; prepare external maturity". Status words: DONE (verified on CI), WRITTEN (in source, CI run pending),
PREPARED (files ready, a maintainer action is needed), OPEN.

| # | Item | Taken from | Status |
|---|---|---|---|
| 1 | ML-KEM backend on libcrux-ml-kem 0.0.12 (hax/F*-verified portable + AVX2/NEON), RustCrypto kept as differential reference | libcrux, mlkem-native | DONE (ci green on 4 OSes, 149667c) |
| 2 | ML-DSA backend on libcrux-ml-dsa 0.0.12 (arithmetic, NTT, serialization verified) | libcrux | DONE (ci green on 4 OSes, 149667c) |
| 3 | State the verification scope per backend precisely (what is proved, under which assumptions), like mlkem-native's SOUNDNESS.md | mlkem-native | WRITTEN (`docs/VERIFICATION_SCOPE.md`; NEON outside libcrux proofs, portable path tested in `verified-portable`) |
| 4 | Point the ACVP / Wycheproof / KAT runners at the shipping backends (ACVP ML-KEM on the shipping path: 501/501 on CI; Wycheproof: 1789 cases also on the shipping libcrux path, conformance run 48722751810; liboqs crosscheck green, run 48722709225; ct-valgrind taint of libcrux decapsulation incl. implicit rejection: 0 errors on 8 x86/ARM jobs, run 49022510982) | AWS-LC CI | DONE |
| 5 | Kani on UV-PQ's own glue only, whole job green: STREAM framing/truncation/extension/reorder, KDF labels, stanza binding, X-Wing combiner layout, decoder panic-freedom | (decision) | PARTIAL: 7/11 harnesses proved on CI incl. the compositional extension proof; stanza/X-Wing/reader harnesses still running |
| 6 | Structural zeroization: heap test over every suite + static gate (`tools/zeroize-gate.py`) | (finding 2026-12-11) | DONE (every suite 0 hits on 4 OSes; gate green) |
| 7 | Benchmarks before/after the backend switch, published with runner CPU (`bench` workflow, PERFORMANCE.md) | mlkem-native | DONE (PERFORMANCE.md: x86 2.6-4.2x faster, ARM 1.8-2.8x; ML-DSA verify on ARM 5-28 % slower) |
| 8 | OSS-Fuzz enrollment (12 cargo-fuzz targets + seed corpus) | BoringSSL, liboqs, Go, CIRCL | PREPARED (`publish/oss-fuzz/`, maintainer submits) |
| 9 | Independent review with a published report | Go (Trail of Bits) | PREPARED (audit brief exists; maintainer decides) |
| 10 | CMVP path decision | AWS-LC, OpenSSL | MAINTAINER_DECISION_REQUIRED |
| 11 | Constant-time check on compiled output (KyberSlash-style regressions) | mlkem-native, Apple DIT | OPEN |
| 12 | Written out-of-scope threats (power, EM, fault) next to the fault-protection design | mlkem-native | OPEN |
| 13 | Cryptofuzz differential harness | AWS-LC | OPEN |
| 14 | X25519MLKEM768 interop as a test target | OpenSSL, wolfSSL, Go, BoringSSL | OPEN |
| 15 | Computational proof of the hybrid KEM combiners (either half intact gives IND-CCA) | X-Wing paper, CryptoVerif | DONE for KEM 0x0001/0x0002 (CryptoVerif, CI run 48737853613); DONE for 0x0004 (CI run 48810323574); X-Wing C2PRI step machine-checked via ML-KEM LEAK-BIND-K-CT (CI run 48840086911); real X25519 group incl. cofactor (CI run 49421428070) |

Not adopted: own primitive implementations (UV-PQ implements no primitives). FrodoKEM, SLH-DSA, P-384 and
X25519/Ed25519 keep their current crates because no formally verified Rust implementation exists to adopt;
FrodoKEM gets extra tests (official KAT 100/100, liboqs bit-for-bit, fuzz target, taint run).
