# UV-PQ peer comparison

Date of research: 2026-12-11. Every source was read on that date unless noted.

Purpose: show where UV-PQ stands next to 13 established libraries, and which of their practices UV-PQ should adopt. It is not a ranking. No speed ordering is given because no like-for-like measurement exists.

Method:
- Facts come from the project pages linked in the source list at the end. A fact that could not be read on a page is marked "unconfirmed" or "not documented on the page read". That is weaker than "the project does not do it".
- CMVP: the NIST site was readable on 2026-12-11. Certificate numbers and algorithm lists below were read live from the validated-modules search and from the individual certificate pages [C1]-[C10]. The modules-in-process list was read live [C0].
- The UV-PQ row uses the maintainers' own facts. UV-PQ is a preview, not independently audited, and has no FIPS validation.
- Some peer pages were summarised by a fetch tool, not read line by line. Treat the cells as pointers to the cited page, and re-check before quoting externally.

## Table 1: algorithms, verification, side channels, faults

| Player | 1. Algorithms and hybrids | 2. Formal verification | 3. Side-channel / constant time | 4. Fault protection |
|---|---|---|---|---|
| UV-PQ (preview) | KEM suites 0x0001 X-Wing (ML-KEM-768+X25519), 0x0002 ML-KEM-1024+P-384, 0x0003 pure ML-KEM-1024, 0x0004 FrodoKEM-1344-SHAKE + ML-KEM-1024 + P-384. Signatures: ML-DSA-65/87 + Ed25519 composites, SLH-DSA-128s/256s + Ed25519, pure ML-DSA-87 | ProVerif symbolic models of the combiners; Kani bounded proofs on envelope framing, KDF labels, X-Wing combiner layout (extension property not yet proved). ML-KEM backend libcrux-ml-kem 0.0.12 (hax/F*-verified) and ML-DSA backend libcrux-ml-dsa 0.0.12 (arithmetic, NTT, serialization hax/F*-verified); both switches pending CI. SLH-DSA (RustCrypto) and FrodoKEM (frodo-kem 0.1.0) are not formally verified | dudect classes, valgrind taint (ct-valgrind) incl. FrodoKEM, heap zeroization test (found and fixed a real leak 2026-12-11) | verify-after-sign for every signature; SLH-DSA signed twice and compared |
| liboqs / OQS | ML-KEM (tier 1), FrodoKEM, BIKE, Classic McEliece, HQC; ML-DSA, SLH-DSA, Falcon, MAYO, UOV and others; LMS/XMSS [1]. Hybrids: not listed on the repo page [1] | Per-variant status points to ALGORITHMS.md [1]; ML-KEM default comes from mlkem-native (see that row below) | valgrind-varlat and MemorySanitizer based tests exist as build options [2] | not documented on the pages read |
| AWS-LC | ML-KEM, ML-DSA and hybrid groups described in a separate PQ readme that could not be fetched (404 at the paths tried) [3]; rustls via AWS-LC offers PQ groups [10]. Exact list: unconfirmed | CI formal verification; s2n-bignum assembly proved in HOL Light [3]. ML-KEM comes from mlkem-native (CBMC + HOL Light) [4]. SAW, CBMC: not named on the pages read | valgrind in CI [5]; ctgrind/dudect not named on the pages read | not documented |
| BoringSSL | PQ and hybrid support not stated on the repo page [6]; BoringCrypto FIPS module has no ML-KEM/ML-DSA in the validated set (see table 2) | not documented on the page read | not documented on the page read | not documented |
| libcrux (Cryspen) | ML-KEM, ML-DSA; hybrids X25519MlKem768Draft00 and X-Wing; also X25519, P-256, Ed25519, RSA-PSS [7] | Crates marked "pre-verification", "verified-hacl" or "verified"; hax toolchain and HACL*/F* (memory safety, functional correctness, secret independence). No Jasmin/EasyCrypt mention [7] | Source aimed at secret independence; binaries "not verified to be side-channel resistant"; zeroization best-effort [7] | not documented |
| Cloudflare CIRCL | ML-KEM 512/768/1024, Kyber, X-Wing, ML-DSA 44/65/87, Dilithium, SLH-DSA (12 sets), FrodoKEM-640-SHAKE, CSIDH [8]. X25519MLKEM768: not mentioned on the page | not mentioned | "Not every package is constant time"; no test method described [8] | not documented |
| Go crypto/mlkem | ML-KEM-768 and ML-KEM-1024 [9]. X25519MLKEM768 in crypto/tls [11]. No ML-DSA in the standard library page read; the validated Go FIPS module lists ML-DSA, see table 2 | not documented | no statement on the page read [9] | not documented for PQ (the blog mentions fault attacks only as rationale for hedged ECDSA) [11] |
| OpenSSL 3.5+ | 3.5.0: ML-KEM, ML-DSA, SLH-DSA; default TLS groups include hybrids, client offers X25519MLKEM768 and X25519. 3.6.0: LMS verify. 4.0.0: curveSM2MLKEM768. 4.1.0: optimised ML-DSA/ML-KEM on ppc64le, x86_64 [12] | not documented on the page read | not documented on the page read | not documented |
| Bouncy Castle | Java 1.79 (Oct 2024) first NIST PQ release with ML-KEM, ML-DSA, SLH-DSA; 1.81 added hybrid and ML-KEM TLS suites [13]. FrodoKEM: unconfirmed | none claimed on the page read [14] | no constant-time statement on the page read [14] | not documented |
| wolfSSL / wolfCrypt | ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA, LMS/HSS, XMSS; hybrids SecP256r1MLKEM768, X25519MLKEM768, SSH mlkem768x25519 [15] | not documented | not discussed on the page read [15] | not documented |
| Microsoft SymCrypt | ML-KEM and ML-DSA in CNG for Windows Insiders and SymCrypt-OpenSSL 1.9.0 [16]. Hybrids: unconfirmed | Rust ML-KEM and SHA-3 proved in Lean via Aeneas (post of 2026-07-13); ML-DSA, FrodoKEM, AES-GCM in progress. Functional correctness only [17] | proofs do not claim constant time [17] | not documented |
| Apple CryptoKit / corecrypto | CryptoKit (OS 26): ML-KEM-768/1024, ML-DSA-65/87; Apple states it adopts hybrids [18]. X-Wing type: unconfirmed | corecrypto ML-KEM and ML-DSA proved against FIPS 203/204 with Isabelle plus SAW/Cryptol (post of 2026-05-22); C and ARM64 assembly; assumes compiler correctness [19] | written for constant time, uses DIT and PAC; leakage covered by testing, not by the proofs [19] | not documented |
| Google Tink | ML-DSA and SLH-DSA in C++ and Go; Java in progress; ML-KEM/KEM API under development (roadmap snapshot Oct 2025) [20] | not documented | not documented | not documented |
| rustls (consumer) | Provider-dependent. rustls-aws-lc-rs (first party) has PQ algorithms; rustls-ring does not; third-party providers include graviola and SymCrypt [21]. Group names: not on the page read | none (consumer) | provider-dependent | provider-dependent |
| mlkem-native (backend of liboqs and AWS-LC, shown for context) | ML-KEM only, C90 [4] | CBMC for memory safety and overflow; HOL Light + s2n-bignum for AArch64/x86_64 assembly (functional, memory safety, constant time) [4] | valgrind checks plus barriers against compiler-introduced leaks; fault injection, power, EM stated out of scope [4] | stated out of scope [4] |

## Table 2: CMVP, tests and fuzzing, speed, license

CMVP column: read live on csrc.nist.gov on 2026-12-11 ([C0] in process, [C1]-[C10] certificates). "ML-KEM/ML-DSA in set" means visible in the Approved Algorithms list of that certificate page. Only certificates I opened are judged; other certificates of the same vendor may differ.

OSS-Fuzz column: checked by requesting `projects/<name>/project.yaml` in google/oss-fuzz on 2026-12-11 (HTTP 200 = project exists, 404 = no project of that name). This is not the same as reading the tree page. A 404 may hide a differently named project.

| Player | 5. FIPS 140-3 / CMVP (live 2026-12-11) | 6. Test vectors, fuzzing | 7. Speed (project-published only) | 8. License |
|---|---|---|---|---|
| UV-PQ | None. No FIPS validation, no module in process | NIST ACVP ML-KEM/ML-DSA/SLH-DSA, Wycheproof, Crucible, FrodoKEM official KAT 100/100, cross-checks vs liboqs 0.16.0, AWS-LC, libcrux, Go, OpenSSL 3.5; cargo-fuzz targets on all parsers; OSS-Fuzz: no. Own lattice-estimator run 2026-12-11 | no published UV-PQ benchmark yet | Apache-2.0 |
| liboqs | Not in the in-process list; no module with that name found [C0]. Repo says not recommended for production [1] | OSS-Fuzz yes (project exists); fuzz suite option in build [2]; ACVP/Wycheproof: unconfirmed | speed_kem, speed_sig programs exist, no results on the page read [1] | MIT, some third-party parts Apache-2.0 / CC0 [1] |
| AWS-LC | Certs 5596 (AWS-LC 4 static) and 5595 (dynamic) validated 2026-11-19, FIPS 140-3 Level 1, active; 5596 lists ML-KEM KeyGen/EncapDecap and ML-DSA KeyGen/SigGen/SigVer, SLH-DSA not listed [C1]. Also 5525 (SafeLogic, 2026-09-16), 5429, 5314, 5298, 5146, 4816, 4631 [C1]. AWS-LC 5 in review (dynamic 2026-10-28, static 2026-10-29) [C0] | libFuzzer 1 h per change plus Cryptofuzz [5]; OSS-Fuzz: no project of that name; ACVP/Wycheproof: not named on the page read | no figure found | Apache-2.0 per repo page [3] |
| BoringSSL | BoringCrypto: many certs, e.g. 5296 (Google, 2026-06-02) and 5612 (Bluebird, 2026-12-10) [C2]. 5296 has no ML-KEM/ML-DSA/SLH-DSA in its list [C3]. More BoringCrypto entries in process [C0] | OSS-Fuzz yes; FUZZING.md exists [6] | no figure found (bench directory only) [6] | Apache-2.0 [6] |
| libcrux | None found; not in process list [C0] | OSS-Fuzz: no project of that name; ACVP, fuzzing: not mentioned on the page read [7] | no figure found on the page read (benchmarks directory exists) [7] | Apache-2.0 and MIT [7] |
| CIRCL | None found; not in process list [C0] | OSS-Fuzz yes; Wycheproof/ACVP: unconfirmed | no figure found (make bench target only) [8] | BSD-3-Clause [8] |
| Go crypto/mlkem | Cert 5581, Go Cryptographic Module (Geomys LLC), initial 2026-11-13, update 2026-11-20, FIPS 140-3 Level 1, active, sunset 2031-11-12; lists ML-KEM KeyGen/EncapDecap and ML-DSA KeyGen/SigGen/SigVer, SLH-DSA not listed [C4]. Earlier v1.0.0 cert 5247 [search result, number not opened by me] | OSS-Fuzz yes (project "golang"); CAVP cert A6650 for v1.0.0; Trail of Bits audit of the module [11] | no figure found | BSD-3-Clause [9] |
| OpenSSL 3.5+ | Cert 5586, OpenSSL FIPS Provider (OpenSSL Corporation), initial 2026-11-13, updates 2026-11-20 and 2026-11-25, Level 1, active, sunset 2031-11-12; lists ML-KEM, ML-DSA and SLH-DSA (KeyGen, SigGen, SigVer or EncapDecap), CAVP A9077 [C5]. Cert 4985 earlier. Several distro modules in process [C0] | OSS-Fuzz yes; ACVP/Wycheproof: unconfirmed | no figure found | Apache-2.0 for 3.x (named in release notes for 3.0.0) [12] |
| Bouncy Castle | BC-FJA certs 4943, 4743, 4847, 4986; 4943 lists LMS SigVer, not ML-KEM/ML-DSA/SLH-DSA, "interim validation", updated 2026-11-10 [C6]. BC-FJA and BC-FNA further entries in process [C0] | OSS-Fuzz: no project of that name; ACVP/Wycheproof: unconfirmed | no figure found | MIT-style licence; FIPS tree separate and under a separate licence [14] |
| wolfSSL | wolfCrypt cert 5548 (2026-10-09), also 5041, 4718; 5548 lists no ML-KEM/ML-DSA/SLH-DSA [C7]. Another wolfCrypt submission pending resubmission [C0]. Vendor page still cites cert 4718 [15] | OSS-Fuzz yes; ACVP/Wycheproof: unconfirmed | no figure found on the page read | License type not stated on the page read; wolfSSL offers commercial licensing [15] |
| SymCrypt | Cert 5313 (Microsoft, 2026-06-05), Level 1, active; no ML-KEM/ML-DSA in its list [C8]. Not in process list [C0] | OSS-Fuzz: no project of that name; unit tests compare against other implementations [16] | no figure found | MIT [16] |
| Apple CryptoKit | corecrypto certs e.g. 5387 (2026-07-09); 5387 lists no ML-KEM/ML-DSA/SLH-DSA [C9]. OS 26 modules in comment resolution [C0] | not open source for CryptoKit itself; OSS-Fuzz: no; test vectors: unconfirmed | no figure found | CryptoKit proprietary (unconfirmed); corecrypto source released 2026-05 per Apple blog [19] |
| Tink | None found; not in process list [C0] | OSS-Fuzz: no project of that name; uses Wycheproof per project pages (how: unconfirmed) | no figure found | Apache-2.0 [20] |
| rustls | Not a module. Inherits provider status (AWS-LC cert 5596 applies only to its FIPS build, which I did not verify rustls uses) | OSS-Fuzz yes; fuzz directory in repo [21] | no figure found | Apache-2.0 / MIT / ISC [21] |

## Per-player notes

- AWS-LC: the clearest example of "PQ inside a FIPS-validated boundary" among the players read. Cert 5596 shows ML-KEM and ML-DSA in the validated set; SLH-DSA is not listed [C1].
- OpenSSL: cert 5586 is the only one I opened that shows all three of ML-KEM, ML-DSA and SLH-DSA [C5].
- Go: the validated module (cert 5581) includes ML-KEM and ML-DSA [C4]. The `crypto/mlkem` package page itself documents only ML-KEM [9].
- Apple and SymCrypt: both have public formal-verification work for PQ code (Isabelle/SAW; Lean/Aeneas) but their CMVP certificates read do not list PQ algorithms [C8][C9][17][19].
- mlkem-native is the most thorough public verification story among the C implementations read (CBMC plus HOL Light including constant time of assembly) [4].
- Tink: archived `google/tink` repo page shows 2024 archive notice; the PQ status comes from the roadmap page [20]. The roadmap date is Oct 2025 and may be stale.
- CMVP sunset: certificates read have 5-year sunset dates in 2031 (e.g. 5581, 5586, 5596).
- Sources for BoringSSL, wolfSSL, OpenSSL for CT and fault columns are repository landing pages only; absence there is not evidence of absence.

## Where UV-PQ is ahead / behind

Ahead (only where the matrix shows it):
- Hybrid breadth in one library: four named KEM suites including one with two PQ components from different math (ML-KEM plus FrodoKEM) and a classical component. Among the rows read, FrodoKEM appears in liboqs, CIRCL (FrodoKEM-640 only) and UV-PQ; no other row lists a hybrid with two PQ families.
- Combiner-level symbolic analysis (ProVerif) and bounded proofs of framing and KDF labels. No peer page read mentions protocol-level models of its combiners.
- Fault countermeasures are documented (verify-after-sign, double SLH-DSA signing). For 12 of 13 peers the column reads "not documented"; mlkem-native states fault injection is out of scope.
- Published heap-zeroization test with a found-and-fixed leak. libcrux and mlkem-native document that zeroization is best-effort or not guaranteed [4][7].

Behind:
- No FIPS 140-3 validation and no module in process. Peers with PQ in a validated set: AWS-LC (5596), OpenSSL (5586), Go (5581) [C1][C4][C5].
- Formal verification of the primitives: only the ML-KEM backend (libcrux, switch pending CI) is covered. ML-DSA, SLH-DSA, FrodoKEM are unverified; mlkem-native, Apple and SymCrypt verify more of their own code.
- No OSS-Fuzz project (liboqs, BoringSSL, OpenSSL, Go, wolfSSL, CIRCL, rustls have one).
- No independent audit (Go module had a Trail of Bits audit [11]).
- No published benchmark. Comparing speed is not possible from this document.
- Production history: peers have years of deployment; UV-PQ is a preview.

## Adopt (prioritised)

P1
1. OSS-Fuzz enrollment for the parsers and the C ABI (from BoringSSL, liboqs, Go, CIRCL): continuous external fuzzing, coverage reports, public bug tracking.
2. Independent third-party review with a published report (from the Go module's Trail of Bits audit [11]): the largest gap for a preview library.
3. Verified-by-construction ML-KEM, and a stated plan for ML-DSA (from libcrux, mlkem-native [4][7]): finish the libcrux switch, then state in SECURITY docs exactly which parts are verified and the assumptions, as mlkem-native does with SOUNDNESS.md.
4. CMVP path decision (from AWS-LC and OpenSSL): decide whether to pursue a validated module boundary; this needs a maintainer decision and a lab, so it is only a recommendation.

P2
5. Published, reproducible benchmark page with CI history and hardware named (from mlkem-native): fills the empty speed column honestly.
6. Constant-time checks on assembly or compiled output, not only dudect and taint tests (from mlkem-native's valgrind variants, Apple's DIT use): add a compiler-output check against KyberSlash-style regressions.
7. Written scope of out-of-scope threats (power, EM, fault) as in mlkem-native [4]; then state the fault-protection design in the same document.
8. Extend verification toward ML-DSA (from SymCrypt's Lean/Aeneas and Apple's Isabelle/SAW work [17][19]): both are public and show it is feasible for Rust or C ML-DSA.

P3
9. Run the Cryptofuzz differential harness against UV-PQ (from AWS-LC CI [5]): cross-implementation diffing finds disagreement bugs that single-library fuzzers miss.
10. Track X25519MLKEM768 interoperability as a test target (OpenSSL 3.5, wolfSSL, Go, BoringSSL ship it by default) so UV-PQ outputs stay compatible with what servers actually deploy [12][15][11].

## Sources (all read 2026-12-11)

CMVP (live, csrc.nist.gov/projects/cryptographic-module-validation-program/):
- [C0] modules-in-process/modules-in-process-list
- [C1] validated-modules/search?ModuleName=aws-lc (certs 5596, 5595, 5525, 5429, 5314, 5298, 5146, 4816, 4631); certificate/5596
- [C2] validated-modules/search?ModuleName=BoringCrypto
- [C3] certificate/5296
- [C4] certificate/5581
- [C5] certificate/5586; validated-modules search for OpenSSL (5586, 4985)
- [C6] certificate/4943; validated-modules search for Bouncy Castle
- [C7] certificate/5548; validated-modules search for wolfCrypt
- [C8] certificate/5313; validated-modules search for SymCrypt
- [C9] certificate/5387; validated-modules search for corecrypto
- [C10] web search result listing certificate/5247 (Go v1.0.0), number not opened

Projects:
- [1] https://github.com/open-quantum-safe/liboqs
- [2] https://github.com/open-quantum-safe/liboqs/blob/main/CONFIGURE.md
- [3] https://github.com/aws/aws-lc
- [4] https://github.com/pq-code-package/mlkem-native
- [5] https://github.com/aws/aws-lc/blob/main/tests/ci/README.md
- [6] https://github.com/google/boringssl
- [7] https://github.com/cryspen/libcrux
- [8] https://github.com/cloudflare/circl
- [9] https://pkg.go.dev/crypto/mlkem
- [10] https://github.com/rustls/rustls (provider list)
- [11] https://go.dev/blog/fips140
- [12] https://github.com/openssl/openssl/blob/master/NEWS.md
- [13] https://www.bouncycastle.org/resources/bouncy-castle-releases-java-1-81-and-c-net-2-6-1/ and https://bouncycastle.org/resources/latest-nist-pqc-standards-and-more-bouncy-castle-java-1-79/
- [14] https://github.com/bcgit/bc-java
- [15] https://www.wolfssl.com/products/wolfcrypt-post-quantum/
- [16] https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-comes-to-windows-insiders-and-linux/4413803 and https://github.com/microsoft/SymCrypt
- [17] https://www.microsoft.com/en-us/research/blog/verifying-rust-cryptography-in-symcrypt-from-standards-to-code/
- [18] https://support.apple.com/guide/security/secc7c82e533/web
- [19] https://security.apple.com/blog/formal-verification-corecrypto
- [20] https://developers.google.com/tink/roadmap and https://github.com/tink-crypto/tink (the page read was the archived google/tink repo)
- [21] https://github.com/rustls/rustls
- OSS-Fuzz existence checks: https://raw.githubusercontent.com/google/oss-fuzz/master/projects/NAME/project.yaml for aws-lc, boringssl, liboqs, openssl, golang, bouncycastle, wolfssl, rustls, circl, tink, libcrux, symcrypt, mlkem-native.
