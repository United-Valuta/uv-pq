# Why UV-PQ is built the way it is

Status 2026-12-09. This page explains the main design decisions, the alternatives we rejected and what each
decision costs, so that others can check our reasoning, reuse what holds up and tell us what does not. The exact
rules are in `SPEC.md`; the adversaries and residual risks in `THREAT_MODEL.md`. UV-PQ is not yet externally
audited.

## 1. No new primitives

**Decision.** Every algorithm is a published standard (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA,
X25519/Ed25519, P-384, AES-256-GCM, HKDF, SHA-2/SHA-3, Argon2id) taken from existing open-source implementations:
OpenSSL 3.5 in TypeScript, RustCrypto in Rust (`PROVENANCE.md`).
**Why.** New cryptography needs years of public analysis. Our contribution is the layer where most real failures
happen: formats, key handling, downgrade rules, defaults, tests.
**Cost.** We inherit our backends' bugs. Mitigation: byte-for-byte differential testing against libcrux and
AWS-LC, liboqs cross-checks, NIST ACVP and Wycheproof vectors, pinned versions with advisory checks.

## 2. Hybrid by default, pure post-quantum as an opt-in

**Decision.** Every default suite combines a post-quantum algorithm with a classical one (SPEC §3).
**Why.** ML-KEM and ML-DSA are young as deployed code; side-channel and implementation bugs keep being found
(an internal research note of 2026-12-09). A hybrid stays secure if either half holds. Several European agencies require
or recommend hybrids during the transition (ANSSI makes it mandatory in its regulated scope).
**Alternative.** Pure ML-KEM-1024 / ML-DSA-87 is NSA CNSA 2.0's end state. It exists as `PURE_PQ` with its own
policy (`CNSA2_POLICY`); the default policy refuses pure objects, so a switch is always explicit on both ends.
**Cost.** Larger keys and signatures, two sets of code paths to test.

### 2a. A second post-quantum anchor from different mathematics (opt-in, draft 2026-12-09)

**Decision.** KEM `0x0004` combines FrodoKEM-1344 (unstructured LWE) with ML-KEM-1024 + P-384 under the universal
combiner of the CFRG hybrid-KEM draft; profile `DIVERSE_PQ` (SPEC §3.3).
**Why.** Against a quantum adversary every other UV-PQ KEM rests on module lattices alone. CIRG (30 Nov 2026)
assessed a quantum algorithm against some structured lattice problems, expects it to improve, and recommends
hybrids of different mathematical foundations. FrodoKEM's plain LWE is the conservative choice inside lattices.
**Alternatives.** HQC (code-based, NIST's chosen backup) has no published FIPS draft yet; BSI advised on
1 Oct 2026 against Classic McEliece for new developments and to prefer ML-KEM and FrodoKEM. Either can be added
later as another suite id without touching existing objects.
**Cost.** About 23 KB keys and ciphertexts, slower decapsulation, Rust only (OpenSSL 3.5 has no FrodoKEM and UV-PQ has
not selected a JavaScript implementation), and an implementation (RustCrypto `frodo-kem` 0.1.0) without an independent audit.

## 3. Two profiles instead of a menu

**Decision.** `INTERACTIVE` (X-Wing = ML-KEM-768 + X25519; ML-DSA-65 + Ed25519) and `LONG_LIVED`
(ML-KEM-1024 + P-384; ML-DSA-87 + Ed25519; SLH-DSA root), plus opt-in `PURE_PQ` and `DIVERSE_PQ` (SPEC §3.1).
**Why.** Most misuse starts with choosing parameters. Two named profiles answer the question "what am I
protecting and for how long", not "which algorithm". Long-lived data gets NIST category 5 and a NIST-curve
classical half; interactive use gets the smaller, faster X-Wing construction from the IETF CFRG draft.
**Cost.** Some deployments would pick differently; they can still choose suites explicitly.

## 4. Context strings are mandatory

**Decision.** Every signature and envelope binds a caller-chosen context (`acme/invoices`); a few prefixes are
reserved for the library (SPEC §5.2, §6).
**Why.** A signature valid for one purpose must never be valid for another (cross-protocol attacks).
**Cost.** One more argument; a wrong context fails as `CONTEXT`, loudly.

## 5. Key-committing envelopes (format v2 is the default)

**Decision.** Each recipient's stanza commits to the data key, so an envelope decrypts to the same plaintext for
every recipient or fails (SPEC §6.1).
**Why.** Plain AES-GCM is not key-committing: a malicious sender can build one ciphertext that opens to different
messages under different keys. `ts/test/keycommit-attack.ts` builds such an attack against v1 and shows v2 refuses it.
**Cost.** A few bytes per recipient; v1 remains readable for old objects, never written by default.

## 6. Policies and downgrade refusal

**Decision.** Every open/verify takes a `Policy` (allowed KEM, signature and AEAD suites). Unknown suites are
`SUITE`, known but refused ones `POLICY`; a policy only gets stricter between releases.
**Why.** Algorithm agility is only safe if the verifier, not the attacker, decides what is acceptable.
**Cost.** Migrations need a deliberate policy change (`CRYPTO_AGILITY_RUNBOOK.md` step 5).

## 7. Small, strict, fail-closed formats

**Decision.** One header (magic, version, kind, suite, length) for every object; canonical encodings only;
trailing bytes, wrong lengths and unknown flags are errors; secret keys are stored as seeds (FIPS 203/204 allow
it), expanded on use. Errors are a fixed set of codes (`API_STABILITY.md`).
**Why.** Parsers are where attackers start. Seeds are small, avoid inconsistent expanded keys, and are easy to
protect. Stable codes let applications react without parsing messages.
**Cost.** Expansion work on every use of a secret key.

## 8. Defensive signing

**Decision.** Every signature is verified after signing before it is returned; SLH-DSA additionally signs twice
with the same randomness in Rust and compares (SPEC §5.2.1).
**Why.** Fault attacks can turn one bad signature into a key leak. The double signing targets SLH-DSA tree
grafting, which a valid-looking signature does not reveal.
**Cost.** Every signing operation includes a verification (and, for SLH-DSA in Rust, a second signing); not
yet measured (`PERFORMANCE.md`). Limits are in `THREAT_MODEL.md`.

## 9. Keys rotate by signed statements, not by convention

**Decision.** A rotation is a statement signed by an authority key, binding old key, new key (with proof of
possession for signing keys), validity and reason; a keyring tracks active / decrypt-only / retired; envelopes are
rewrapped without re-encrypting payloads (SPEC §7).
**Why.** Rotation fails in practice when it depends on everyone updating a config at the same time.

## 10. Secret keys at rest: KEK, passphrase, hardware, KMS

**Decision.** One protected-key object with three methods: a 32-byte KEK, a passphrase (Argon2id with enforced
minimums) or phone hardware (StrongBox / TEE / Secure Enclave wraps a random DEK). KMS support is the KEK method
with the KEK wrapped by a symmetric KMS key (`KMS_INTEGRATION.md`). RSA or EC wrapping is refused.
**Why.** A post-quantum key wrapped by an RSA key is only as safe as that RSA key.

## 11. TLS is not reinvented

**Decision.** For connections UV-PQ supplies a profile and checks on top of the platform TLS library
(`TLS_INTEGRATION.md`), plus an optional channel binding that signs the TLS exporter with a UV-PQ key.
**Why.** TLS libraries are among the most reviewed code there is; a parallel transport would be less safe. The
binding adds post-quantum authentication where both ends already know each other's keys, without waiting for
post-quantum WebPKI certificates.

## 12. One format, many languages

**Decision.** TypeScript is the reference; Rust is the core for every other language through one C ABI (Dart,
Kotlin/Java, Swift, Python, Go, WASM). All of them must pass the same vector files.
**Why.** Interop bugs between implementations are security bugs (a message one side accepts and another reads
differently). One core plus shared vectors keeps them aligned.

## 13. Evidence before claims

**Decision.** Public statements are limited to what tests and sources show: "built on FIPS 203/204/205", "hybrid",
"self-tested in the UV-PQ Assurance Lab". No "quantum-proof", no "certified", no "validated" until an independent
body says so. The Assurance Lab report marks a check PASS only for a green run at the same commit.
**Why.** Over-claiming in security misleads the people who rely on it.
