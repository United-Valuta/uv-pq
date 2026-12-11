# Parameter levels of the algorithms in UV-PQ — published estimates (2026-12-10)

What this is: the security level of each parameter set UV-PQ uses, as **published by the algorithm teams and NIST**.
No new attack research; an own estimator run (2026-12-11) is recorded under "Not verified" below. The figures were read at the primary sources on 2026-12-10 by the
United Valuta Cryptography Assurance Lab (register 2026.12.3); UV-PQ cites them here and did not re-read every table
itself. The CI category gate (`tools/assurance/check-uvpq-category.mjs`) checks that the category-5 policies and
profiles only contain suites whose components are listed below as category 5.

Higher is harder. "Core-SVP" is the conservative lattice-cost model the teams use (cost of one SVP call at the BKZ
block size; classical 2^0.292·b, quantum 2^0.265·b). "Refined" is the team's own gate-count estimate. NIST category
1/3/5 means at least as hard as key search on AES-128/192/256 (NIST call for proposals, evaluation criteria §4.A.5).

| Parameter set | UV-PQ suites | Category | Published estimate | Primary source |
|---|---|---|---|---|
| ML-KEM-768 | `0x0001` (X-Wing) | 3 | core-SVP classical 183, quantum 166 bits; refined 2^215.1 gates | FIPS 203 Table 2; Kyber specification v3.02 (2021-08-04) Table 4 |
| ML-KEM-1024 | `0x0002`, `0x0003`, `0x0004` | 5 | core-SVP classical 256, quantum 232 bits; refined 2^287.3 gates; decryption failure 2^-174.8 | FIPS 203 Table 2; Kyber specification v3.02 Table 4 |
| ML-DSA-65 | `0x0101` | 3 | MLWE core-SVP 182 / 165; MSIS core-SVP 186 / 169; refined 2^217 gates | FIPS 204; Dilithium specification v3.1 (2021-02-08) Table 1 |
| ML-DSA-87 | `0x0102`, `0x0105` | 5 | MLWE core-SVP 252 / 229; MSIS core-SVP 265 / 241; refined 2^285 gates | FIPS 204; Dilithium specification v3.1 Table 1 |
| SLH-DSA-SHA2-128s | `0x0103` | 1 | stated "at least as secure as" AES-128 key search (no separate bit estimate) | FIPS 205 §11 |
| SLH-DSA-SHA2-256s | `0x0104` | 5 | stated "at least as secure as" AES-256 key search | FIPS 205 §11 |
| FrodoKEM-1344-SHAKE | `0x0004` | 5 (target) | LWE classical / quantum / plausible 275 / 250 / 197 bits; refined 2^305.4 gates; failure 2^-252.5 | FrodoKEM specification (2021-06-04) Tables 2, 10, 11; ISO/IEC 18033-2 Amd 2 |
| AES-256-GCM | `0x0201` | 5 (defines it) | category 5 is defined by AES-256 key search | FIPS 197; NIST CfP §4.A.5 |
| X25519, Ed25519 | classical halves of `0x0001`, `0x01xx` | — | about 128 bits classical; **0 against a large quantum computer** | SP 800-57 Pt 1 Rev 5 Table 2; NIST IR 8547 |
| P-384 | classical half of `0x0002` | — | about 192 bits classical; **0 against a large quantum computer** | SP 800-57 Pt 1 Rev 5 Table 2; NIST IR 8547 |

Reading the table for a hybrid: the suite is as strong as its strongest component against the adversary you
consider. Against a quantum adversary only the post-quantum component counts; the classical half protects against
a flaw in the young post-quantum component. `0x0004` has two post-quantum components from different mathematics
(module lattices and plain LWE), so it stays category 5 if either holds (SPEC §3.3).

Not verified (open, recorded honestly):
- **Own lattice-estimator run: done 2026-12-11** (workflow `lattice-estimator`, GitHub runner, SageMath container;
  github.com/malb/lattice-estimator at commit 67e4e7d7f658b572128c22698a0fb6226e1e8358; parameter sets as shipped by
  the estimator; `rough` mode = core-SVP style cost, 2^0.292·b classical sieving). log2 of the cheapest estimated cost:

  | estimator set | used in UV-PQ as | cheapest attack | log2(rop) | others |
  |---|---|---|---|---|
  | Kyber768 | ML-KEM-768 (X-Wing, 0x0001) | dual_hybrid | 174.3 | usvp 182.2 |
  | Kyber1024 | ML-KEM-1024 (0x0002, 0x0003, 0x0004) | dual_hybrid | 241.8 | usvp 255.2 |
  | Frodo1344 | FrodoKEM-1344 (0x0004) | dual_hybrid | 261.0 | usvp 271.6 |
  | Dilithium3_MSIS_StrUnf / _WkUnf | ML-DSA-65 (forgery side, MSIS) | lattice | 176.1 / 186.3 | |
  | Dilithium5_MSIS_StrUnf / _WkUnf | ML-DSA-87 (forgery side, MSIS) | lattice | 253.5 / 265.4 | |
  | Kyber512, Frodo640, Frodo976, Dilithium2 | not used | | 115.5, 140.3, 201.5, 121.8 | |

  These are core-SVP style numbers under the estimator's cost models (not gate counts), so they sit below the teams'
  refined gate-count estimates in the table above, as expected; they agree with the published core-SVP figures in
  order of magnitude and ranking. The ML-DSA key-recovery side (MLWE) is not in the estimator's scheme list and was
  not run. Re-run monthly by the same workflow; a drop between runs is a watch item (CRYPTO_AGILITY_RUNBOOK §E).
- **FIPS 204 vs Dilithium v3.1, value by value: checked 2026-12-11** (FIPS 204 Tables 1-2 and Appendix D;
  Dilithium specification v3.1 Tables 1-2, text extracted from the official PDFs). For ML-DSA-65 / Dilithium3 and
  ML-DSA-87 / Dilithium5 every lattice parameter is **equal**: q = 8380417, d = 13, tau = 49 / 60,
  gamma1 = 2^19, gamma2 = (q-1)/32, (k,l) = (6,5) / (8,7), eta = 4 / 2, beta = 196 / 120, omega = 55 / 75; public
  keys 1952 / 2592 B in both. **Different:** the challenge hash c~ is longer in FIPS 204 (lambda = 192 / 256 bits,
  Appendix D.2), so signatures are 3309 / 4627 B against 3293 / 4595 B; Appendix D.1 also lengthens rho' and mu to
  512 bits and changes tr. These are hash lengths, not the lattice problem, so the MLWE/MSIS estimates above apply
  unchanged to ML-DSA. The Kyber parameters were checked to be unchanged in FIPS 203.
- **Recent results:** CIRG (statement 1, 2026-11-30) places the new quantum structured-lattice algorithm far above
  2^1000 operations against ML-KEM-512 / ML-DSA-44 and notes it does not apply directly to the ring degree used by
  ML-KEM / ML-DSA. As of 2026-12-10 no published result has lowered an estimate in this table.
- Classical algorithms and their category are given for completeness; UV-PQ never relies on them alone against a
  quantum adversary.
