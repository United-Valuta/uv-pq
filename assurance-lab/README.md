# UV-PQ Assurance Lab

United Valuta's own, free, public testing lab for UV-PQ. Everything runs in public CI, is reproducible from the
repository, and ends in one report per commit (`ASSURANCE_REPORT.md`, with a Sigstore provenance attestation).

**What it is not.** The lab is *self-tested by United Valuta*. It is not a FIPS 140-3 or CAVP validation, not a
certification and not an independent audit. An official validation needs an independent NVLAP-accredited CST
laboratory (`VALIDATION_ROUTES.md`). Wording for public use: "self-tested in the UV-PQ Assurance Lab".

## Test matrix
| Area | Workflow | What |
|---|---|---|
| Algorithm vectors | `conformance` | NIST ACVP sample vectors (ML-KEM, ML-DSA, SLH-DSA), Wycheproof, IETF X-Wing vector |
| ACVP module wrapper | `acvp-wrapper` | `rust/uvpq/src/bin/uvpq-acvp-wrapper.rs` (BoringSSL acvptool protocol): answers checked against the OpenSSL-made KATs; acvptool `-regcap` offline |
| NIST ACVP demo server | `acvp-demo` | full demo session via `assurance-lab/acvp-demo.sh run`; **NOT_CONFIGURED** until NIST demo credentials exist (requesting them = e-mail to NIST = Founder decision) |
| Known answers, interop, fuzzing | `ci` | UV-PQ vectors, power-on self-test KATs, all bindings, structure-aware fuzzing, dudect-style timing |
| Second implementations | `difftest-awslc` | RustCrypto vs AWS-LC, both directions |
| Verified-arithmetic oracle | `difftest-libcrux` | byte-for-byte vs libcrux (hax/F*) |
| Constant time | `ct-valgrind` | ctgrind-style Valgrind taint check with negative control |
| Protocol proofs | `formal` | ProVerif models |
| Code proofs | `kani` | Kani bounded model checking (written; first run after push) |
| Reproducible builds | `reproducible` | bit-identical builds on two builders |
| Supply chain | `supply-chain` | cargo-deny, npm audit, OSV |

The report (`ts/tools/assurance-report.ts`, tested in `ts/test/assurance-report.test.ts`) only writes PASS for a
successful run **at the same commit**; a missing run is NOT_RUN, an unconfigured one NOT_CONFIGURED, anything
else FAIL. Each run writes `ASSURANCE_REPORT.md`, `report.json` (format `uvpq-assurance-report/1`, for dashboards)
and a static, script-free `index.html`. Publishing that page on GitHub Pages is prepared and OFF until the
repository variable `UVPQ_LAB_PAGES` is `on` (a Founder decision). `publish/workflows/assurance-lab.yml` runs it after every lab workflow and daily.

## Known gaps
ACVP demo credentials (the wrapper is written and runs in CI only after the next push; its capability registration is unconfirmed by NIST until a first demo session); wrapper covers SHA2-512, SHA3-256, SHAKE-256, AES-256-GCM, HKDF-SHA-512, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA verify, Ed25519, ECDH P-384 (not SLH-DSA keyGen/sigGen, not ML-DSA external mu); ML-DSA/SLH-DSA signing not covered by the constant-time method; no integrity
self-test of the binary; no SP 800-90A DRBG inside the module (`SELF_TESTS.md`); no independent audit yet.

## Applications for free external audits
Prepared separately; nothing has been sent.
