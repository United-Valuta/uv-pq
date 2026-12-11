# UV-PQ research round — 2026-12-09

Date: 2026-12-09. Delta round on top of two internal research notes of 2026-12-08 (not published). Facts already established there
are not repeated unless this round re-checked them or found something new.

Rules for this file: every fact names its source (URL + date where known). **UNVERIFIED** = only a
secondary source was found, or the primary source could not be read in this round. UV-PQ is built on
NIST FIPS 203/204/205 and has not been externally audited.

---

## 1. NIST

| Item | Status on 2026-12-09 | Source |
|---|---|---|
| **FIPS 206 FN-DSA (Falcon)** | Still no Initial Public Draft. On 2026-09-28 the FIPS 206 team (R. Perlner) proposed a new plan: FIPS 206 specifies one signing procedure precise enough for KAT validation, **fixed-point arithmetic only** (keygen 32.32, signing 64.64; 32.64 acceptable); floating point possibly allowed for keygen but not signing; other compatible signing methods could follow in later SPs with their own KATs and domain separation. No publication date given. | [pqc-forum, 2026-09-28](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y/m/a11CmUsuBQAJ); [NIST PQC news page](https://csrc.nist.gov/projects/post-quantum-cryptography/news) (no FIPS 206 entry) |
| **HQC (FIPS 207)** | Selected 2025-03-11 (NIST IR 8545). NIST's 2025 plan: draft "in about a year", final in 2027. No draft listed on the NIST news page as of today; an IETF draft dated 2026-10-20 states FIPS 207 was not yet published, not even as IPD. A report that the IPD will require a seed-only private key format is **UNVERIFIED** (Hacker News thread only). | [NIST news 2025-03-11](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption); [draft-preussmattsson-tls-hqckem](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/) |
| **Additional signatures on-ramp** | **Round 3** since 2026-05-14 (NIST IR 8610): nine advanced — FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV. HAWK was withdrawn by its team ("The submission team has withdrawn HAWK", NIST round-3 page, updated 2026-10-13); **8 remain**. Round 3 is expected to last about two years. Withdrawal followed Anthropic's 2026-07-28 report of an improved, still exponential-time key-recovery attack on HAWK that roughly halves effective key size; Anthropic states it does not affect other NIST signature candidates or lattice cryptography in general. | [NIST news 2026-05](https://www.nist.gov/news-events/news/2026/05/nine-candidates-advance-third-round-additional-digital-signatures-pqc); [NIST round 3 page](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures); [Anthropic, 2026-07-28](https://anthropic.com/research/discovering-cryptographic-weaknesses); [Leiden University, 2026-08](https://www.universiteitleiden.nl/en/news/2026/08/ai-helps-uncover-weakness-in-cryptographic-method-of-leiden-researchers) |
| **NIST IR 8547** (transition) | **Final 2026-10-27.** Primary text (PDF, "October 2026"): NIST "will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035"; ECDSA, EdDSA and RSA signatures: *deprecated after 2030, disallowed after 2035*; the 2030–2035 window does not change the earlier EO 14412 / OMB M-26-15 deadlines (federal high-value/high-impact: PQ key establishment by 2030-12-31, PQ signatures by 2031-12-31). On hybrids (§3.2): NIST "will accommodate the use of a hybrid key-establishment mode and dual signatures in FIPS 140 validation when suitably combined with a NIST-approved scheme"; the SP 800-56C generic composite technique "is allowed, even if T is derived from an unapproved source (including a disallowed algorithm)". A forum clarification that the 2035 disallowance does not apply to hybrids is reported (attribution between NIST staff disputed in secondary sources: **UNVERIFIED** who wrote it). | [csrc.nist.gov/pubs/ir/8547/final](https://csrc.nist.gov/pubs/ir/8547/final); [PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf); [pqc-forum thread](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/uHMw8RNGkC8) |
| **SP 800-227** (KEM recommendations) | Final 2025-09-18 (re-checked). | [NIST PQC news](https://csrc.nist.gov/projects/post-quantum-cryptography/news) |
| SP 800-230 (draft), SP 800-133r3 (draft) | SP 800-230 IPD 2026-04-13 (additional SLH-DSA sets, limited signature use); SP 800-133r3 IPD 2026-04-17 (key generation), comments closed 2026-06-16. | [NIST PQC news](https://csrc.nist.gov/projects/post-quantum-cryptography/news) |

**Lattice cryptanalysis context (new since 2026-11-30).** Anthropic published four papers (with Lean
formalisations) giving a quantum algorithm for small-rank module lattices that is quasi-polynomial in
the ring degree but exponential in the rank. Reviewers and the authors describe it as not practical
for ML-KEM / ML-DSA parameters (these fix n = 256 and grow the rank). ANSSI's opinion of 2026-12-04:
no immediate operational threat; keep migrating; hybridise; "choose the highest available security
parameters and diversify mathematical foundations" (as summarised by Le Monde Informatique;
primary page not readable this round, so the parameter wording is **UNVERIFIED** at source).
Sources: [pqc-forum thread](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/No-cfdfij_M);
[ePrint 2026/3212](https://eprint.iacr.org/2026/3212) (feasibility critique, Dec 2026);
[ePrint 2026/3208](https://eprint.iacr.org/2026/3208) (follow-up on RLWE subfields);
[Le Monde Informatique on the ANSSI opinion](https://www.lemondeinformatique.fr/cybersecurite-conformite/ia-et-cryptographie-l-anssi-maintient-le-cap-sur-2030);
[ANSSI opinion page](https://cyber.gouv.fr/actualites/avis-de-lanssi-sur-avancees-permises-par-lia-et-leur-impact-sur-la-cryptographie/).
Relevance: this is a reason for UV-PQ's hybrid default and its hash-based (SLH-DSA) root layer, not a
break of anything UV-PQ uses.

## 2. IETF

| Item | Status on 2026-12-09 | Source |
|---|---|---|
| Hybrid TLS 1.3 groups | **RFC 10024** (Aug 2026, Proposed Standard): X25519MLKEM768 (0x11EC, Recommended), SecP256r1MLKEM768 (0x11EB), SecP384r1MLKEM1024 (0x11ED). | [datatracker](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) |
| ML-DSA / SLH-DSA / ML-KEM in X.509 | RFC 9881 ML-DSA (Oct 2025), RFC 9909 SLH-DSA (Dec 2025, pure + HashSLH-DSA), RFC 9935 ML-KEM (Mar 2026). | [rfc9881](https://www.rfc-editor.org/info/rfc9881); [rfc9909](https://www.rfc-editor.org/rfc/rfc9909.txt); [rfc9935](https://datatracker.ietf.org/doc/rfc9935/bibtex/) |
| Composite ML-DSA | **RFC 10073** (Nov 2026): 18 composites. Ed25519 only with ML-DSA-44 and ML-DSA-65 (`id-MLDSA65-Ed25519-SHA512`, OID …6.48). ML-DSA-87 pairs with P-384, brainpoolP384r1, Ed448 (SHAKE256 pre-hash), RSA-3072/4096-PSS, P-521. **No ML-DSA-87 + Ed25519** (re-confirmed). | [datatracker](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) |
| Composite ML-KEM | draft-ietf-lamps-pq-composite-kem-**24**, RFC Editor queue ("Awaiting Editor Assignment", page updated 2026-12-04). Defines 12 composites incl. `id-MLKEM768-X25519-SHA3-256` (…6.58) and `id-MLKEM1024-ECDH-P384-SHA3-256` (…6.63). | [datatracker](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/) |
| HPKE-PQ | draft-ietf-hpke-pq-05 (2026-07-06), WG document, no shepherd/AD yet. KEM ids: ML-KEM-512/768/1024 = 0x0040/41/42; MLKEM768-P256 0x0050, **MLKEM1024-P384 0x0051**, MLKEM768-X25519 0x647a. The draft does not use the name "X-Wing". | [datatracker](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) |
| X-Wing | draft-connolly-cfrg-xwing-kem-11 (2026-09-23), **Independent Submission, ISE state "Submission Received"**; not a CFRG document; "no formal standing" in the IETF. | [datatracker](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) |
| OpenPGP PQC | **RFC 9980** (Jun 2026): MUST ML-DSA-65+Ed25519 and ML-KEM-768+X25519; SHOULD ML-DSA-87+Ed448 and ML-KEM-1024+X448; SLH-DSA-SHAKE (128s/128f/256s) MAY. | [rfc9980](https://www.rfc-editor.org/rfc/rfc9980.html) |
| MLS PQ cipher suites | draft-ietf-mls-pq-ciphersuites-08 (2026-11-18), **IESG Evaluation**, telechat 2026-12-17, one DISCUSS open, IANA "Not OK". 11 suites; 0x0010–0x0017 are PQ/hybrid KEM with **classical** signatures; only 0x0020–0x0022 use ML-DSA (44/65/87); none uses a hybrid signature. | [datatracker](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/) |

## 3. Government guidance

| Authority | Requirement | Source / confidence |
|---|---|---|
| **NSA CNSA 2.0** | ML-KEM-1024 and ML-DSA-87 for all classification levels; hybrid not required by NSA. New NSS acquisitions CNSA 2.0-compliant from **2027-01-01** (CNSSP 15). A 2026-12-02 NSA/CISA/ONCD call for faster migration is reported. Later "exclusively by" dates (2030–2033 by category) differ between secondary sources. | Primary FAQ PDF returned HTTP 403 this round; dates **UNVERIFIED** at source. [FAQ v2.1 link](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF); [pqc-forum note](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/LjxXXEOzgZ4) |
| **BSI TR-02102-1 (2026-01)** | Hybrid key establishment with ML-KEM-768 or ML-KEM-1024 (FrodoKEM also named); Classic McEliece advised against for new deployments, revision planned early 2027. Whether "hybrid only" is a recommendation or a hard requirement is reported differently. | Secondary only, **UNVERIFIED** (BSI PDF not read this round). [Fraunhofer AISEC overview](https://www.aisec.fraunhofer.de/en/spotlights/Competence-Center-PQC/developments-in-pqc.html). Corroboration: liboqs 0.17.0 disabled Classic McEliece by default citing "a BSI recommendation" ([release 2026-12-09](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0)) |
| **ANSSI** | Hybridisation mandatory in the regulated scope, strongly recommended elsewhere; not needed for hash-based signatures (SLH-DSA, XMSS, LMS); CatKDF / CasKDF for KEM combiners; sensitive systems migrated by end 2030, no new products without PQ after that; PQ requirements in product qualification from 2027 (most critical) / 2028 (others). | [ANSSI PQC FAQ](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/faq-pqc/); 2026-12-04 opinion via [Le Monde Informatique](https://www.lemondeinformatique.fr/cybersecurite-conformite/ia-et-cryptographie-l-anssi-maintient-le-cap-sur-2030) |
| **Netherlands (NCSC / AIVD)** | NCSC and QvC-NL (2026-12-04) urge faster preparation, endorse the EU roadmap, prioritise high-risk / long-confidentiality systems. No explicit NCSC hybrid rule found. Main Dutch guidance remains the PQC Migration Handbook 2nd ed. (AIVD/CWI/TNO, Dec 2024). | [Dutch IT Channel, 2026-12-04](https://www.dutchitchannel.nl/news/766654/ncsc-pleit-voor-snelle-pqc-migratie) (secondary); [Handbook 2.0](https://ir.cwi.nl/pub/32989/PQC_migratie_handboek_NL_2.0.pdf) |
| **EU (NIS Cooperation Group)** | Coordinated roadmap (2025-06-23): start by end 2026, high-risk by end 2030, as much as feasible by end 2035. An FAQ covering hybrids exists; its hybrid wording not read this round. Second deliverable in progress. | [EC roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography); [EC policy page](https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography) |

UV-PQ fit: hybrid default (BSI/ANSSI), category-5 `LONG_LIVED` / `CAT5_POLICY` (ANSSI "highest
parameters", CNSA levels), pure `PURE_PQ` / `CNSA2_POLICY` (CNSA end state), SLH-DSA roots
(ANSSI hybrid exception). Gaps: no CatKDF suite (ANSSI/ETSI), Ed25519 not paired with ML-DSA-87 in any
IETF RFC, no validated module.

## 4. Implementation attacks and side channels

New this round:
- **RustCrypto `ml-kem` 0.3.5 / 0.3.7 (2026-12-08/09):** 0.3.5 removes operand-dependent timing in
  `Compress_d` on **Arm Cortex-M3**; 0.3.7 uses fixed-iteration multiplication for secret
  coefficients on **plain RV32I** (no hardware multiplier). 0.3.5 also switches to 16-bit NTT
  arithmetic and caches the expanded matrix (2–8 KiB per key). No GHSA in RustCrypto/KEMs.
  [CHANGELOG](https://raw.githubusercontent.com/RustCrypto/KEMs/master/ml-kem/CHANGELOG.md);
  [advisories](https://github.com/RustCrypto/KEMs/security/advisories) (none published); crates.io: latest 0.3.7.
- **wolfSSL CVE-2026-10097:** AVX2 ML-KEM-1024 ciphertext comparison skipped the last 32 bytes, breaking
  IND-CCA2; key recovery with ~350 chosen ciphertexts reported. [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-10097)
- **Bouncy Castle CVE-2024-14041** (KyberSlash-type division, 1.73–1.78; NVD entry published 2026-07-28). [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-14041)
- **ML-DSA power/EM side channels (2026):** public-template attack using rejected and accepted iterations,
  hedged mode gives no protection ([2026/056](https://eprint.iacr.org/2026/056)); horizontal fusion, ML-DSA-87
  key from 4 traces, first-order masked from ≤90 ([2026/1904](https://eprint.iacr.org/2026/1904)); NTT
  shuffling alone insufficient ([2026/2658](https://eprint.iacr.org/2026/2658)); noisy-randomness leakage
  ([2026/1712](https://eprint.iacr.org/2026/1712)); ILWE + a timing leakage in ML-DSA
  ([2026/2091](https://eprint.iacr.org/2026/2091), which implementation is **UNVERIFIED**).
- **Faults on rejection sampling:** systematic evaluation ([2026/2567](https://eprint.iacr.org/2026/2567)).
- **liboqs 0.17.0** (2026-12-09) fixed a thread-unsafe static buffer in SNOVA AVX2 verify (not used by UV-PQ).

Re-checked (already in the 2026-12-08 file): RustCrypto `ml-dsa` advisories GHSA-hcp2-x6j4-29j7
(decompose timing, 2026-01-09), GHSA-5x2r-hc65-25f9 (repeated hint indices, 2026-01-27),
GHSA-h37v-hp6w-2pp8 (`UseHint` off-by-two when r0 = 0, ≤ rc.4, fixed rc.5, 2026-01-31; impact stated as
false rejection) — [RustCrypto/signatures advisories](https://github.com/RustCrypto/signatures/security/advisories);
libcrux-ml-dsa RUSTSEC-2026-0076/-0077 (2026-03-24), -0125/-0126 (2026-05-13) — [RustSec](https://rustsec.org/packages/libcrux-ml-dsa.html);
SLasH-DSA Rowhammer universal forgery on OpenSSL 3.5.1 SLH-DSA; OpenSSL treats faults as out of its threat model
([arXiv 2509.13048](https://arxiv.org/abs/2509.13048v2)).

### Does it affect UV-PQ?

Pinned facts checked in the repo today: `ml-kem =0.3.4`, `ml-dsa =0.1.2`, `slh-dsa =0.2.0`,
`curve25519-dalek 5.1.0`; oracles `libcrux-ml-kem/-ml-dsa =0.0.12`, `aws-lc-rs 1.19`; `deny.toml` bans
`ml-dsa <0.1.0` and `ml-kem <0.3.0`; no Cortex-M / RISC-V targets appear anywhere in the repo; ML-DSA
and SLH-DSA signing are hedged (SPEC §5.2).

| Attack / issue | Affects UV-PQ? | Why |
|---|---|---|
| KyberSlash family (BC CVE-2024-14041, pqc_kyber), Clangover CVE-2024-37880, liboqs CVE-2024-36405 | **No** | Not used in product paths (TS = OpenSSL 3.5, Rust = RustCrypto). liboqs is a cross-check oracle only. Valgrind taint job covers ML-KEM decapsulation incl. implicit rejection on x86-64/ARM64. |
| RustCrypto `ml-kem` Cortex-M3 `Compress_d` / RV32I multiply timing (fixed 0.3.5 / 0.3.7) | **No for current targets; unknown for WASM** | UV-PQ pins 0.3.4, which contains the old code, but ships no M3 / RV32I builds. On WASM the multiply is whatever the host engine emits; on x86-64/ARM64 hosts it is a hardware multiply — not measured by UV-PQ (**unknown**). Becomes **yes** if anyone builds the Rust core for those MCUs with 0.3.4. |
| RustCrypto `ml-dsa` decompose timing (RUSTSEC-2025-0144) | **No** | Fixed in 0.1.0-rc.3; 0.1.2 pinned; `deny.toml` bans <0.1.0. Note: ML-DSA signing is outside the Valgrind method. |
| RustCrypto `ml-dsa` repeated hint indices (CVE-2026-24850), `UseHint` r0 = 0 | **No** | Fixed in rc.4 / rc.5; covered by the <0.1.0 ban. No dedicated regression vector found in `ts/test` or `rust/uvpq/tests` (Wycheproof runs as `examples/wycheproof.rs`; whether a workflow runs it was not found this round). |
| libcrux-ml-dsa RUSTSEC-2026-0076/0077/0125/0126 | **No** (product); oracle only | UV-PQ uses libcrux 0.0.12 only in `difftest-libcrux`; fixes landed in 0.0.8/0.0.9 per `research/B_foundation.md`. 0.0.13 released 2026-12-09 (contents not reviewed). |
| wolfSSL CVE-2026-10097 (partial ciphertext compare) | **No** (wolfSSL not used) | Lesson applies: UV-PQ has no byte-position sweep test proving every ciphertext byte (incl. the last 32) changes the ML-KEM output on all backends — **unknown** coverage. |
| ML-DSA power/EM template and horizontal attacks (2026/056, /1904, /2658, /1712) | **Out of scope, would apply** | Threat model A8 covers timing only. RustCrypto `ml-dsa` and OpenSSL ML-DSA are not masked (**unverified for OpenSSL**). A device that signs while an attacker measures power/EM (phone, HSM-less server with physical access) is exposed. Hedging does not help per 2026/056. |
| ML-DSA timing leakage per 2026/2091 | **Unknown** | Which implementation leaked is not established here. UV-PQ has only dudect-style informational timing for signing. |
| Faults producing **invalid** signatures (Ed25519 DFA, ML-DSA loop-abort/nonce faults, ePrint 2026/1344) | **Mitigated** | Verify-after-sign (SPEC §5.2.1) refuses them, in TS and Rust. |
| Faults on ML-DSA rejection checks that still yield **valid** signatures (2026/2567 class) | **Partly / unknown** | Verify-after-sign cannot catch a valid-but-leaky signature. No redundancy for ML-DSA (unlike SLH-DSA). |
| SLH-DSA tree-grafting faults, SLasH-DSA Rowhammer | **Mitigated in Rust; partly in TS** | Rust signs twice with the same `opt_rand` and compares (R-05). TS (OpenSSL via `node:crypto`) cannot; it relies on verify-after-sign, which does not catch grafting, and on rare offline signing. |
| Supply chain (PQClean archived, pqcrypto-* unmaintained) | **No** | Banned / not used (R-04). |

## 5. How others do it (checked 2026-12-09)

- **liboqs 0.17.0** (2026-12-09): OpenSSL ≥3.0 required; libjade formally verified Kyber removed (upstream
  source no longer retrievable); Classic McEliece off by default and removed in 0.18.0; MQOM v3, UOV/MAYO/SNOVA
  updated to round 3 (not interoperable with 0.16.0); ML-DSA via mldsa-native in low-RAM mode. README still
  says not for production. [release](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0)
- **AWS-LC v5.16.0** (2026-12-08): maintenance release (e.g. speculation barriers with DIT on Apple ARM64,
  cleansing SHA-512 context in Ed25519). **mlkem-native / mldsa-native v2.1.0** (2026-11-26): new RV32IM
  ML-DSA backend ("constant-time operation requires data-independent multiplication latency"), AVX-512 Keccak,
  lower RAM. [aws-lc](https://github.com/aws/aws-lc/releases/tag/v5.16.0); [mldsa-native](https://github.com/pq-code-package/mldsa-native/releases/tag/v2.1.0)
- **BoringSSL 0.20261208.0** (2026-12-08) public headers: `mlkem.h`, `mldsa.h` (ML-DSA-44/65/87 with a
  `context` argument, seed import `*_private_key_from_seed`, external-mu "message representative" API),
  `slhdsa.h` (SLH-DSA-SHA2-128s and SHAKE-256f, seed keygen, prehash), `xwing.h` (32-byte private key,
  1216-byte pk, 1120-byte ct, external-entropy encap). [headers](https://github.com/google/boringssl/tree/0.20261208.0/include/openssl)
  Relevance: unlike aws-lc-rs 1.19 (no ML-DSA context), BoringSSL exposes everything UV-PQ needs for a
  differential oracle on `0x0001`, `0x0101/0x0102`, `0x0103`. Byte-identity of BoringSSL's X-Wing seed
  expansion with draft-11 is **UNVERIFIED**.
- **Signal SPQR / triple ratchet** (2025-10-02): ML-KEM-768 "Braid" sent in erasure-coded chunks alongside
  messages; keys from the Double Ratchet and SPQR both go into the KDF; ProVerif models; Rust code translated
  to F* with hax on every CI run. The post does not cover identity keys. [signal.org/blog/spqr](https://signal.org/blog/spqr/)
- **Apple iMessage PQ3** (2024-02-21): Kyber-1024 + P-256 at setup; Kyber-768 ratchet about every 50
  messages, at least every 7 days; authentication classical (ECDSA P-256); Stebila game-based proof and
  ETH Tamarin model. [security.apple.com](https://security.apple.com/blog/imessage-pq3/)

---

## 6. Improvements for UV-PQ

Priority = exposure × likelihood ÷ effort. LOCAL = doable in the repo without spending, publishing or
contacting anyone. FOUNDER = needs a decision, money, an approval to download/push, or an external party.

1. **LOCAL — Upgrade `ml-kem` 0.3.4 → 0.3.7 behind the full lab.** Re-run power-on KATs, ACVP/Wycheproof,
   `difftest-awslc`, `difftest-libcrux`, `ct-valgrind` (x86-64/ARM64 matrix) and reproducible build; 0.3.5
   changed the NTT arithmetic and adds a per-key matrix cache (memory + zeroization check). Add a `deny.toml`
   ban `ml-kem <0.3.7` once green, and a note in `rust/README.md` that MCU targets need ≥0.3.7.
2. **LOCAL — ML-KEM ciphertext byte-sweep test** (lesson of CVE-2026-10097): for ML-KEM-768/1024 and all
   three KEM suites, flip each byte position (incl. the last 32) and assert the implicit-rejection secret
   differs from the real one, in Rust, TS and through the C ABI.
3. **LOCAL — Explicit ML-DSA verifier regression vectors** for the known bug classes: repeated hint indices,
   hint-count overflow/panic, `UseHint` with r0 = 0, z-norm bound, non-reduced intermediates — as fixed test
   files run by `cargo test` and the TS suite; and make `examples/wycheproof.rs` part of a CI workflow if it is
   not already (could not confirm this round).
4. **LOCAL — BoringSSL as a third differential oracle** (CI job, pinned tag): X-Wing from seed, ML-DSA-65/87
   **with context = suite name**, SLH-DSA-SHA2-128s. This covers exactly what aws-lc-rs cannot (R-08 blocker)
   and gives an independent check of the UV context binding.
5. **LOCAL — Composite ML-KEM / HPKE interop note and test.** Compare UV `0x0001` and `0x0002` byte-for-byte
   with `id-MLKEM768-X25519-SHA3-256` / `id-MLKEM1024-ECDH-P384-SHA3-256` (composite-kem-24) and HPKE
   0x647a / 0x0051 (vectors already in `vectors/hpke-pq-05-kem-vectors.json`); document where they match or
   differ and, if needed, plan an export like R-06. No suite change.
6. **LOCAL — Threat model / SPEC wording updates:** A8 explicitly timing-only; add power/EM ML-DSA attacks as a
   named residual (hedging does not help); state that verify-after-sign cannot catch faults that yield valid
   signatures (ML-DSA rejection-check faults) and that TS SLH-DSA has no grafting protection; record the WASM
   multiply question as unknown.
7. **LOCAL — Update standards references:** IR 8547 final wording (deprecated after 2030 / disallowed after
   2035; hybrid and dual signatures accommodated in FIPS 140 when combined with an approved scheme; SP 800-56C
   composite allowed with an unapproved T); HAWK withdrawn, 8 round-3 candidates; FN-DSA fixed-point plan;
   HQC IPD still pending; MLS PQ suites still lack hybrid signatures — in SPEC references
   (other files: separate change).
8. **LOCAL — ML-DSA signing timing evidence:** extend `ct-valgrind` with declassification hooks for public
   rejection-loop outcomes (local patch in the test crate only), or add a dedicated dudect target for signing;
   addresses the documented gap and the 2026/2091 class.
9. **LOCAL — Watch list, no code:** reserve nothing for FN-DSA/HQC until FIPS 206/207 IPDs exist; add them as
   research-only suites then, never as defaults.
10. **FOUNDER — Push to run CI** (Kani, ACVP wrapper, BoringSSL oracle, lab report): nothing is proved until
    the public CI is green.
11. **FOUNDER — Default category for long-lived data:** after the lattice papers ANSSI asks for the highest
    available parameters; making `LONG_LIVED` / `CAT5_POLICY` the documented default for archives is a policy
    choice.
12. **FOUNDER — Download approvals:** RFC 10073 test-vector file and composite-kem-24 vectors for byte checks.
13. **FOUNDER — NIST ACVP demo credentials** (e-mail to NIST), **independent audit** funding
    (applications prepared, not sent), **FIPS 140-3 validation** route, and **CatKDF suite** only if an EU-regulated
    customer asks.
14. **FOUNDER — Physical side-channel scope:** whether UV products that sign on phones or servers need a masked
    ML-DSA backend or hardware keys (cost/vendor decision).

## Implementation status of the LOCAL items (2026-12-09, same day)

| # | Item | Status |
|---|---|---|
| 1 | ml-kem 0.3.4 → 0.3.7 | **Prepared, not done.** No Rust toolchain on the development machine, and CI builds with `--locked`, so the lockfile must be refreshed with cargo (`cargo update -p ml-kem --precise 0.3.7` in `rust/`, the same pin bump in `ct-valgrind`, `difftest-*`, `fuzz`), then the full lab run, then a `deny.toml` ban on < 0.3.7. Recorded as a residual in THREAT_MODEL.md. |
| 2 | Ciphertext byte sweep, every byte incl. the last 32 | **Done in TS** (`ts/test/kem-sweep.test.ts`, 3/3 pass locally for 0x0001/0x0002/0x0003); Rust version `rust/uvpq/tests/kem_sweep.rs` written, runs in CI (not yet run). C ABI: covered through the same Rust function. |
| 3 | ML-DSA verifier regression vectors | Wycheproof ML-DSA verify runs in `conformance.yml` (pinned commit, public repo); hand-written hint/UseHint vectors not added. Open. |
| 4 | BoringSSL as third oracle | Open (CI work; needs a BoringSSL build in a workflow). |
| 5 | Byte-level interop note vs LAMPS composite KEMs / HPKE ids | Open. |
| 6 | Threat model update | **Done**: physical side channels and faults named as residuals, verify-after-sign limit stated, ml-kem version residual (THREAT_MODEL.md). |
| 7 | Standards references in SPEC | Open; this report is the reference until then. |
| 8 | ML-DSA signing timing evidence | **Written**: `uvpq-ct-valgrind mldsa` (informational, logs kept), not yet run (SIDE_CHANNELS.md). |
| 9 | FN-DSA / HQC watch list | No code, by design. |

## 7. Second round, same day: "different mathematics" (claims checked against primary sources)

A research report received on 2026-12-09 asked for a second post-quantum anchor from different mathematics, the
highest security levels, 256-bit symmetric keys, SLH-DSA for long-lived signatures, the 2026 ML-DSA side-channel
attacks as regression cases, and algorithm ids in every format. Its claims were checked against the primary
sources before anything went into code or docs. Pages read on 2026-12-09:

| Claim | Primary source | Verdict |
|---|---|---|
| CIRG statement 1 (30 Nov 2026): a quantum algorithm against some Ring/Module-LWE problems; for ML-KEM-512 / ML-DSA-44 the cost is far above 2^1000 quantum operations (a scale illustration, not a security level); no classical improvement; no improvement on unstructured lattices; "reasonable to expect that the attack will be improved"; recommends continuing the transition, the highest security level each application can support, hybrids of different mathematical foundations, agile systems, and standardising more diverse designs | https://cirg.org/statements/1/ (Cryptography Incident Review Group) | Confirmed |
| HAWK key recovery by an AI model: HAWK-256 cost from about 2^64 to a demonstrated 2^38, about 60 hours, about US$100k; a 7-of-10-round AES-128 attack that remains impractical | https://anthropic.com/research/discovering-cryptographic-weaknesses (28 Jul 2026) | Confirmed (source is the vendor; HAWK withdrawal is the independent signal) |
| First-order masked ML-DSA key recovery with at most 90 traces; ML-DSA-87 in 4 traces | ePrint 2026/1904, Zhao et al., "When Module Lattice Leaks: Horizontal Fusion Attacks on ML-DSA Implementation", ACM CCS 2026 | Confirmed (lab power traces on a target device; the 4-trace result is against the implementation without masking) |
| Hedged (randomised) ML-DSA signing gives no side-channel protection in that scenario | ePrint 2026/056, "Rejection Matters", IEEE DATE 2026 (Cortex-M4 power traces) | Confirmed |
| HQC standard (FIPS 207) | NIST PQC project page, updated 9 Dec 2026 | No draft published; "selected for ongoing standardization" |
| FrodoKEM standardised by ISO in June 2026 (ISO/IEC 18033-2 Amd 2), FrodoKEM-976 and -1344 (AES and SHAKE), not -640 | draft-longa-cfrg-frodokem-security-considerations (IETF I-D, June 2026); RustCrypto `frodo-kem` README cites the same amendment | Confirmed via two secondary sources; the ISO catalogue page was not read |
| BSI (1 Oct 2026): do not use Classic McEliece in new developments for now; prefer ML-KEM and FrodoKEM; HQC to be recommended once standardised | BSI press release `Classic-McEliece_261001` (German) | Confirmed; the release names no specific attack paper |
| NCSC: hash-based signatures (SLH-DSA, LMS, XMSS) fit firmware and software signing | https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography | Confirmed |
| ANSSI names FrodoKEM as a conservative alternative | ANSSI follow-up position paper (2023) | Not verified here: the PDF text could not be read; only cited by the IETF I-D |
| CNSA 2.0 details (AES-256 for all levels, ML-KEM-1024, ML-DSA-87, SHA-384/512, LMS/XMSS) | NSA CNSA 2.0 FAQ | Not re-read (HTTP 403); unchanged from earlier rounds |

What UV-PQ did with it (same day, committed locally):

| # | Action | State |
|---|---|---|
| 1 | Second PQ anchor from different mathematics | KEM `0x0004` FRODO1344-MLKEM1024-P384 (SPEC §3.3): FrodoKEM-1344-SHAKE + MLKEM1024-P384 under the UK universal combiner. Chosen over HQC (no FIPS draft yet) and Classic McEliece (BSI advice of 1 Oct 2026). Rust only; FrodoKEM component pinned to the official KAT 0. **Source written, not yet compiled or run** (CI runs on the public repository; this round is local only). |
| 2 | CNSA profiles as the preferred choice where performance allows | Already present: `PURE_PQ` / `CNSA2_POLICY` (ML-KEM-1024 + ML-DSA-87) and `CAT5_POLICY`; `CAT5_POLICY` now also accepts `0x0004` in Rust. |
| 3 | SLH-DSA for long-lived signatures | Already the root suite of `LONG_LIVED` (`0x0104`) and now of `DIVERSE_PQ`; release signing uses SLH-DSA roots. Release verification accepts only `0x0104` (SLH-DSA-SHA2-256s + Ed25519). `0x0103` (SLH-DSA-SHA2-128s, category 1) stays in the default policy for compatibility; new long-lived roots should use `0x0104`. |
| 4 | 256-bit symmetric, hashes ≥ 256 bit | Payload and key wrapping were already AES-256-GCM only, KDF HKDF-SHA-512, combiners SHA3-256. Gap found and closed: the UV-PQ TLS profile allowed OpenSSL's `TLS_AES_128_GCM_SHA256`; it now offers only `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256`, and `assertPqTls` refuses other suites (tested with real handshakes). Key ids are 16 bytes of SHA3-256: an identifier, not an authenticator (the key itself is bound into the KDF and signatures). |
| 5 | ML-DSA side-channel attacks of 2026 as regression cases, fault tests | The two papers are physical power-analysis attacks on a device; a software test cannot reproduce them. Recorded as a threat residual (THREAT_MODEL.md, physical side channels) with what would test them (a trace-collection lab on target hardware). Already in place: deterministic ML-DSA signing is not used as a side-channel defence, ML-DSA signing is logged informationally under ct-valgrind, and verify-after-sign is the existing fault countermeasure. |
| 6 | Algorithm ids in every format | Holds: every UV-PQ object carries version + suite ids (keys, envelopes per stanza and AEAD, signatures, rotation statements, release manifests and provenance statements via their signature objects). The KMS container (`UVPQKMS\x01`) carries a format version, not an algorithm id: the wrap algorithm is the KMS provider's (only symmetric 256-bit keys are accepted), and the protected key inside carries its own suite id. |
