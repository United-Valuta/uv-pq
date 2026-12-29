# UV-PQ against the EU sources (ECCG ACM v3.0, EU PQC roadmap, NL PQC Migration Handbook)

Status: mapping written 2026-12-27 from the primary documents (read in full text that day). LAB, internal red team,
no audit. This is a reading of public documents, not a certification, an evaluation or a statement that UV-PQ
"complies" with anything. EUCC certification is done by an accredited body against a specific product, not by us.

## Sources (primary, checked 2026-12-27)

| Source | Version | Where |
|---|---|---|
| ECCG Agreed Cryptographic Mechanisms (EUCC) | v3.0, December 2026 | certification.enisa.europa.eu, "EUCC Guidelines on Cryptography" |
| EU Coordinated Implementation Roadmap for the transition to PQC (NIS Cooperation Group) | 23 June 2025 (page updated 3 Sep 2026) | digital-strategy.ec.europa.eu |
| The PQC Migration Handbook (AIVD, CWI, TNO) | revised and extended 2nd edition, December 2024 | aivd.nl |
| NIST IR 8547, Transition to PQC Standards | final, October 2026 | csrc.nist.gov/pubs/ir/8547/final |

ACM v3 has two "agreed" classes: **R** (recommended) and **A** (admissible).

## TLS 1.3: the three ECCG hybrid groups

ACM v3, section 7, "TLS v1.3 Supported Groups" lists three hybrid groups as **R**: `0x11EB` SecP256r1MLKEM768,
`0x11EC` X25519MLKEM768, `0x11ED` SecP384r1MLKEM1024. Classical groups (secp256r1/384/521, x25519/x448, brainpool)
are **A**.

UV-PQ has all three: `rust/uvpq/src/tls_hybrid.rs` (shares, RFC 10024 order and sizes) and the OpenSSL 3 provider
`rust/uvpq-ossl-provider` (KEM + keymgmt for the three groups). SecP256r1MLKEM768 was added 2026-12-27. The OpenSSL
handshake matrix for the three groups is in the private CI workflow; it has not run since (CI paused until
1 January), and the local run is waiting for WSL.

**EU TLS profile** (proposal for deployments that want to stay inside ACM v3 R): offer only these three groups, in the
order SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768 for long-lived data, or X25519MLKEM768 first for
performance. Which order to ship as default is a product choice, not something ACM v3 decides.

## UV-PQ suites against ACM v3

| Suite | Components and ACM v3 status | Reading |
|---|---|---|
| `0x0001` X-Wing (ML-KEM-768 + X25519) | ML-KEM **R** (Notes 62, 63: hybridise; prefer 1024 or 768), X25519 **A** | Hybrid as Note 62 requires. Combiner checked 2026-12-27 (next section): the shape of an SP 800-227 section 4.6.2 one-step combiner, without the SP 800-56C counter prefix. |
| `0x0002` MLKEM1024-P384 | ML-KEM-1024 **R**, P-384 **A** | Hybrid. Combiner: SHA3-256 C2PRI (draft-irtf-cfrg-concrete-hybrid-kems); checked 2026-12-27, same reading as `0x0001`. |
| `0x0003` pure ML-KEM-1024 (opt-in) | ML-KEM **R**, but Note 62: "shall be combined with a classical cryptomechanism" | Outside ACM v3 as a standalone KEM. Stays opt-in for CNSA 2.0 (no change; a change needs a maintainers' decision). |
| `0x0004` FrodoKEM-1344 + `0x0002` (opt-in draft) | FrodoKEM **R** (Note 64: 1344 or 976), ML-KEM-1024 **R**, P-384 **A** | Hybrid; combiner checked 2026-12-27: the SP 800-227 section 4.6.3 IND-CCA-preserving form, without the counter prefix. |
| `0x0101` ML-DSA-65 + Ed25519 | ML-DSA **R** (Note 52: not standalone; Note 57: 87 or 65), EdDSA **A** | Matches Note 52's example of hybridisation: both signatures concatenated, valid only if all verify. |
| `0x0102` ML-DSA-87 + Ed25519 | as above | as above |
| `0x0103` SLH-DSA-SHA2-128s + Ed25519 | SLH-DSA: Note 53 agrees only security levels 3 and 5 | **Not agreed**: 128s is level 1. This suite is in UV-PQ's default policy, so an EU deployment that wants ACM v3 must not use `0x0103`. |
| `0x0104` SLH-DSA-SHA2-256s + Ed25519 | SLH-DSA level 5 **R** (standalone allowed, Note 54), EdDSA **A** | Agreed; the Ed25519 half is optional extra assurance under Note 54. |
| `0x0105` pure ML-DSA-87 (opt-in) | Note 52: should not be used standalone | Outside ACM v3 as a standalone signature. Stays opt-in (unchanged; a change needs a maintainers' decision). |
| LMS/HSS verify (`uvpq-pki`) | **R**, standalone allowed (Notes 54, 55, 56) | Verification only; H5/H10 of the SHA-256 sets. |
| ML-DSA X.509 (`uvpq-pki`) | ML-DSA **R** but Note 52 | Pure ML-DSA certificates are standalone ML-DSA; the composite id-MLDSA65-Ed25519-SHA512 is the hybrid form. |

Opt-in policy since 2026-12-27: `Policy::eu_strict()` (Rust) and `EU_STRICT_POLICY` (TypeScript). It accepts
KEM `0x0001`, `0x0002` (and `0x0004` in Rust, which the TypeScript reference does not implement), SIG `0x0101`,
`0x0102`, `0x0104` and AES-256-GCM. It refuses `0x0103` and the standalone `0x0003`/`0x0105` with `POLICY`
(fail-closed; tests `rust/uvpq/tests/eu_strict.rs`, `ts/test/eu-strict.test.ts`). A deployment chooses it
explicitly; the default policy and default key generation are unchanged, and nothing is enforced globally.
Changing the global default needs a maintainers' decision. Using this policy is not a certification claim, and
the combiner reading below still applies. C ABI: `uvpq_verify_eu_strict` and the `uvpq_open` flag
`UVPQ_OPEN_EU_STRICT` (8); the Python, .NET, PHP, Ruby, Go and Swift bindings expose both.

## Key combiners against ACM v3 section 3.9 (checked 2026-12-27)

Read on 2026-12-27 from the primary documents: ECCG ACM v3.0 section 3.9 with Note 30, NIST SP 800-227 (September
2025) sections 4.6.1 to 4.6.3, and NIST SP 800-56C Rev. 2 section 4.1. This is UV-PQ's own reading of those
documents against SPEC section 5.1 and section 3.3: LAB, internal red team, no audit. No evaluator or certification
body has assessed it.

What the documents say:
- ACM v3 section 3.9 agrees three combiner families, all **R**: the NIST KEM combiners of SP 800-227 section 4.6.2,
  CatKDF and CasKDF (ETSI). Note 30: of the SP 800-227 combiners, the recommended ones are those built on the
  one-step key derivation of SP 800-56C.
- SP 800-227 section 4.6.2 approves `K = KDM((S1, S2, ...), OtherInput)` with an SP 800-56C key-derivation method,
  if at least one shared secret comes from an approved KEM (or from SP 800-56A/56B). FixedInfo is chosen by the
  protocol and may carry ciphertexts, encapsulation keys, parameter sets and a domain separator. How the
  comma-separated inputs are encoded is left to the application; simple concatenation can be appropriate.
- SP 800-227 section 4.6.3 encourages combiners that keep IND-CCA security if either component is IND-CCA, and
  gives `H(K1, K2, c1, c2, ek1, ek2, domain_sep)` with a SHA-3 hash as the example. Encapsulation keys are not
  needed for that property.
- SP 800-56C Rev. 2 section 4.1 writes the one-step KDF as `K(i) = H(counter || Z || FixedInfo)`, with a
  4-byte big-endian counter that is `0x00000001` for the first block. SHA3-256 is an approved `H` (Option 1,
  Table 1).

| Suite | Combiner (SPEC) | Reading against section 3.9 |
|---|---|---|
| `0x0001` X-Wing | `SHA3-256(ss_M \|\| ss_X \|\| ct_X \|\| pk_X \|\| label)` | Shape of an SP 800-227 one-step combiner: Z = `ss_M \|\| ss_X` (ML-KEM-768 is an approved KEM), FixedInfo = `ct_X \|\| pk_X \|\| label`, H = SHA3-256, all fields fixed length. Two differences: (a) no 4-byte counter prefix, which SP 800-56C section 4.1 writes out; (b) the ML-KEM ciphertext and key are not in FixedInfo. (b) is allowed, because FixedInfo is optional; IND-CCA then rests on ML-KEM's C2PRI property (X-Wing draft) instead of the generic section 4.6.3 argument. Not CatKDF or CasKDF. |
| `0x0002` MLKEM1024-P384 | `SHA3-256(ss_PQ \|\| ss_T \|\| ct_T \|\| ek_T \|\| "MLKEM1024-P384")` | Same structure and the same two differences as `0x0001`. |
| `0x0004` FrodoKEM-1344 + `0x0002` | `SHA3-256(ss_F \|\| ss_T \|\| ct_F \|\| ct_T \|\| ek_F \|\| ek_T \|\| Label)` | Exactly the section 4.6.3 form (both ciphertexts, both keys, domain separator), again without the counter prefix. SP 800-227 needs one secret from an approved KEM: FrodoKEM is not NIST-approved, and `ss_T` is the combined key of `0x0002`, built from the approved ML-KEM-1024. SP 800-227 does not say whether such a combined key counts; for ACM v3 this matters less, because FrodoKEM itself is **R**. |

Result: all three combiners follow the structure ACM v3 Note 30 recommends (one hash call over both shared secrets
plus fixed-length context, with an approved SHA-3 hash), but none matches SP 800-56C section 4.1 byte for byte,
because the counter prefix is missing. Whether an evaluator accepts a single-block one-step KDF without the
counter is **open**; UV-PQ does not claim that these combiners are "NIST KEM combiners" in the section 3.9 sense.

A literal variant, `SHA3-256(0x00000001 || Z || FixedInfo)`, would change every shared secret. Under the rule in
SPEC section 5.1.2 that means new KEM suite ids, and it would no longer interoperate with X-Wing
(draft-connolly-cfrg-xwing-kem-11) or with draft-irtf-cfrg-concrete-hybrid-kems-04, which UV-PQ follows exactly.
Not built. It becomes worth building only if an EU certification needs it.

## EU roadmap and NL handbook in the CBOM

`ts/tools/cbom.ts` now writes, per detected algorithm:
- `nlHandbookQuantumWeakness`: the handbook's score (section 2.2): 2 = quantum-vulnerable, 1 = symmetric / hash
  (attention later), 0 = post-quantum or hybrid. For an application the score is the highest of its algorithms,
  except a hybrid-AND construction, where it is the lowest.
- `nlHandbookLevel`: Table 4.2. ML-KEM-1024 and ML-DSA-87 are "recommended", ML-KEM-768 and ML-DSA-65 "acceptable",
  both deployed in hybrid combination. SLH-DSA level 5 is "recommended", levels 3 and 1 "acceptable".
- `euRoadmap` (quantum-vulnerable algorithms only): the roadmap's milestones are high-risk use cases by
  31-12-2030 and medium-risk by 31-12-2035. It advises "standardised and tested hybrid solutions, whenever feasible
  and suitable".
- `eccgAcm3`: the ACM v3 status above. Mechanisms the document does not name get no property, so a missing property
  does not mean "not agreed".

NIST IR 8547 (final, October 2026) remains the basis for the urgency levels. Quantum-vulnerable public-key
algorithms are deprecated after 2030 and disallowed after 2035. 112-bit symmetric security is disallowed in 2030.
SHA-1 is disallowed in FIPS-validated modules after 2030.
