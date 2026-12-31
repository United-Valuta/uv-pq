# Changelog

## 0.1.0-preview.10 (prepared 2026-12-15, not tagged, nothing published)
Release candidate; tag and publication only after the maintainers' release approval. Preview, not yet independently audited. UV-PQ objects, envelopes, signatures and all existing vectors are
unchanged; everything below is additive except the breaking API changes marked below.
- **Internal red-team follow-ups (2026-12-30; LAB, internal red team, no audit).**
  - Suite revocation, fresh installs (Lab R8-13, 2026-12-31, **breaking**): release verification (TS
    `verifyRelease`, Rust `verify_release`, both CLIs, C ABI `uvpq_release_verify`) refuses an empty revocation state
    with exit 3; products ship the current signed statement in the installer. New reason `baseline` (a signed state
    that may list no suites, cumulative). A first statement may now be a `restore` (it lists the suites still
    revoked), so an install made after a restore learns the current state.
  - Suite revocation, root sets (Lab R8-14, 2026-12-31, **breaking C ABI**): `uvpq_revocation_verify` gains
    `root_updates` after `root_set` and verifies against the installed set plus signed root-set updates (new Rust
    `verify_revocation_chain`, TS `verifyRevocationChain`); a forged newer root set is refused (exit 12).
    Revocation vectors: 37 cases (was 33), with `rootSet2Update`, `forgedRootSet2`, `forgedUpdate`.
  - Reserve root suite (Lab R8 item 3, 2026-12-31): root-set format `uv-release-rootset/2` with `reserveK` and
    `reserveRoots` (`0x0102`, ML-DSA-87 + Ed25519; format /1 bytes unchanged). Reserve roots count only together with
    the `0x0104` quorum in the revocation of `0x0104` (activation), and alone once it is accepted (release keys,
    root-set updates, later revocations). Rust `RESERVE_ROOT_SUITE`, `RootMode`, `root_mode`, `encode_root_set_reserve`;
    TS `RESERVE_ROOT_SUITE`, `rootMode`, `modeQuorum`, keygen `--role reserve-root`, rootset `--reserve-k/--reserve-root`.
    Revocation vectors: 45 cases (`rootSetReserve`, `pinned: 3`).
  - Suite revocation delivery (Lab R8 item 4, 2026-12-31): revocation feed `uv-revocation-feed/1`
    (`ts/tools/revocation-feed.ts`: `encodeFeed`, `parseFeed`, `pullFeed`, `pack` / `pull` CLI; the feed is
    verified against the installed root set and stored state, never trusted) and a LAB end-to-end measurement with
    simulated products (`ts/tools/revocation-e2e.ts`).
  - Key rotation anti-rollback (Lab R4-1): new sequenced rotation statement (kind `0x31`, SPEC §7.2a) with an
    authority-signed sequence per key line, and an ordered check against a stored state that refuses rollback,
    equivocation, a chain break, a retired key coming back and any legacy `0x30` statement (downgrade). Kind `0x30`
    is unchanged for standalone checks, which now report `antiRollback: false`. 30 cross-implementation vectors.
  - Provenance session heads (Lab R2-1): a signed head (count and last link) so a tool-call log cut off at the end is
    refused; the chain alone never detected that. A stored `SessionHeadState` with the ordered check (Lab R2-1a) also
    refuses an older head, a second head with the same count, another session and anything after a closed head.
  - Quorum helper (Lab R2-2): k-of-n over one context and message, counting distinct listed signers.
  - API: added (TS) `issueRotationSequenced`, `verifyRotationSequenced`, `verifyRotationOrdered`, `newRotationState`,
    `SESSION_HEAD_CONTEXT`, `sessionHeadFor`, `signSessionHead`, `verifySessionHead`, `verifyToolCallChainWithHead`,
    `verifyToolCallLogOrdered`, `verifyQuorum`, `MAX_QUORUM_SIGNATURES`, types `RotationState`, `SequencedRotation`,
    `SessionHead`, `SessionHeadState`; field
    `Rotation.antiRollback`. (Rust) `issue_rotation_sequenced`, `verify_rotation_sequenced`, `verify_rotation_ordered`,
    `RotationState`, `provenance::{sign_session_head, verify_session_head, verify_tool_call_chain_with_head,
    session_head_for, verify_tool_call_log_ordered, SessionHeadState}`, `objects::verify_quorum`; field `Rotation::anti_rollback`.
  - Release verification honours an accepted suite revocation (Lab R8-1). **Breaking (release verifier only):**
    the accepted revocation state is a required argument everywhere: TS `verifyRelease({ revocation })` (also
    checked at run time), Rust `VerifyArgs::revocation`, the TS and Rust CLIs `--revocation <statement>|none`, and the
    C ABI `uvpq_release_verify(..., revocation, revocation_len, ...)` (NULL/0 = none accepted; added before
    `max_age_days`). A revocation of the root suite `0x0104` or the release suite `0x0102` refuses every release
    (exit 3); an inconsistent state is refused. Also: the suite registry lists the Rust policies of `0x0004` (Lab
    R8-4), a Rust test checks the registry against the crate in both directions (R8-5), and the crypto-agility
    runbook uses the sequenced rotation with the ordered check (R8-2).
  - Suite revocation restore rule and C ABI (Lab R8 retest, 2026-12-30). New reason `restore`: a suite comes back
    only through a `restore` statement signed by the quorum of a newer root set than the accepted statement's; it may
    list no suites. `restore` under the same set, or a statement for an older set than the accepted one, is refused.
    A rotation alone restores nothing (R8-9). 33 cross-implementation vectors (9 new). C ABI: new
    `uvpq_revocation_verify` (R8-8); `uvpq_release_verify` refuses a non-NULL revocation pointer with length 0
    (R8-10). TypeScript refuses a malformed revocation state such as `{}`, `{ sequence: NaN }` or `[]` (R8-11). New
    LAB tool `ts/tools/suite-drill.ts` runs the six-step revocation drill in TypeScript and, optionally, the native
    verifier (R8-7). Reserve release suite: verifiers accept release keys in `0x0104` (SLH-DSA-256s + Ed25519) next to
    `0x0102`, so after a revocation of `0x0102` the recovery update is accepted in-band; a revoked release-key suite is
    refused; a root key cannot be the release key. API: TS `RESERVE_RELEASE_SUITE`, `generateRole('reserve')`,
    `keygen --role reserve`, optional `verifyChain(set, cert, releasePolicy)`; Rust `RESERVE_RELEASE_SUITE`,
    `verify_chain_with`.
- **Internal pre-audit fixes (2026-12-29; internal review, no audit).** Three findings from an internal
  three-reviewer pass, each with a regression test in Rust and TypeScript:
  - release verifier: the state file now also pins `rootSetSha256`; a different root set under an already-seen
    version (a fork signed by the same old quorum) is refused with exit 11. Older state files adopt the digest on
    first use. The state file gains one optional field; `uv-release-state/1` files without it still read.
  - envelope `rewrap`: a stanza already present under a kid that is being added (for example one spliced in from
    another envelope) is dropped and the added key is wrapped fresh, so the new recipient can always open.
  - streaming envelope: the KEM ciphertext bound was 4,096 bytes, which refused suite `0x0004` (23,361 bytes);
    the bound is now the largest KEM ciphertext. New round-trip test for `0x0004` streaming.
  - **API (TypeScript):** `MAX_DECAP_ATTEMPTS` (8). `open`/`rewrap` try at most 8 stanzas that match the given keys;
    beyond that they fail `AUTH` (an injected envelope could otherwise force up to 1,024 decapsulations). Rust:
    `envelope::MAX_DECAP_ATTEMPTS` (8), same rule; written, its test not yet built or run.
  - C ABI: on error no output is written; calls with two outputs check both pointers first (B-L4). JNI: no exception
    is thrown on top of a pending one (B-L3). Written; not yet built or run.
- **Boundary hardening from the internal assurance pass (2026-12-29; written, Rust build and fuzzing pending).**
  PKCS #11 token and OpenSSL provider: every exported entry point runs inside a catch_unwind guard (a panic returns
  the call's failure value instead of aborting the host process). New fuzz targets: `tls_hybrid_shares`, `ffi_entry`,
  `pkcs11_sequence`, `ossl_provider_kem`. PKCS #11: CKA_PRIVATE is FALSE and TRUE is refused (no login to enforce
  it); attribute values zeroized; the handle counter skips live handles after a 32-bit wrap; bad C_Sign/C_Verify
  arguments end the operation. X25519 secret copies wiped in tls_hybrid. C ABI: input lengths bounded by isize::MAX.
  The negative-control provider build refuses to load without `UVPQ_ALLOW_NEGATIVE_CONTROL=1`. Conformance: the
  ACVP run on the shipping libcrux ML-DSA path is a CI step.
  - **API (Rust):** `uvpq_pkcs11::caught_panics()` and `uvpq_ossl_provider::caught_panics()`.
- **More assurance-pass fixes (2026-12-29).**
  - TypeScript: the X25519 all-zero check no longer exits early.
  - Python, PHP and Ruby: the native shared-secret buffers are wiped after use.
  - ct-valgrind covers P-256 ECDH.
  - The zeroize gate covers the C ABI, PKCS #11 and provider crates.
  - The boundary crates (C ABI, PKCS #11, provider) refuse to compile with panic = "abort" outside fuzzing; the C ABI
    crate also exempts wasm32, where abort is the target default.
  - A heap zeroization test for the C ABI crate (raw KEM seeds and secret key objects across the ABI, buffers released
    with `uvpq_buf_free`, positive control). Written; first run pending.
  - The same heap check for the PKCS #11 module (seeds and ML-KEM shared secret; sign, verify, decapsulate, attribute
    read-back, destroy, finalize; positive control). Written; first run pending.
  - The same heap check for the OpenSSL provider (per TLS group: client secret and shared secret; keygen and
    encapsulation under a quarantine, decapsulation and key free armed; positive controls). Written; first run pending.
- **CBOM framework mapping and EU profile (2026-12-27).** `ts/tools/cbom.ts` adds per-algorithm properties from four
  primary documents read that day: NL PQC Migration Handbook (quantum weakness score, Table 4.2 level), EU PQC
  roadmap milestones, ECCG Agreed Cryptographic Mechanisms v3.0 status, NIST IR 8547 final (wording corrected for
  112-bit symmetric and SHA-1). New `docs/EU_PROFILE.md` maps every suite and the three ACM v3 TLS hybrid groups;
  finding: `0x0103` (SLH-DSA-128s) is not agreed under ACM v3 (levels 3 and 5 only). JVM module built with Maven
  3.9.16 (multi-release jar verified).
- **API: EU strict policy in the bindings (2026-12-27).** Python `verify_eu_strict` / `open(eu_strict=True)`, .NET
  `VerifyEuStrict` / `Open(euStrict: true)`, PHP `verifyEuStrict` / `open(euStrict: true)`, Ruby `verify_eu_strict` /
  `open(eu_strict: true)`, Go `VerifyEuStrict` / `OpenEuStrict`, Swift `verifyEuStrict` / `open(euStrict:)`. Tested
  locally on Windows: Python 9/9, .NET 9/9, PHP 8/8, Ruby 8/8. Go and Swift not compiled here (no toolchain).
- **API: EU strict policy in the C ABI (2026-12-27).** `uvpq_verify_eu_strict` and the `uvpq_open` flag
  `UVPQ_OPEN_EU_STRICT` (8), declared in both `uvpq.h` copies; unknown flag bits stay refused. Test
  `eu_strict_through_the_abi`. Default verify and open unchanged.
- **uvpq-scan framework fields (2026-12-27).** `ts/tools/scan.ts` adds `frameworks` (NL handbook score and level,
  EU roadmap milestone, ECCG ACM v3 status) for the negotiated key exchange, from the same functions as the CBOM;
  the CBOM's X-Wing / MLKEM1024-P384 `eccgAcm3` text now carries the combiner reading. Offline test, no network.
- **API: opt-in EU strict policy (2026-12-27).** `Policy::eu_strict()` (Rust) and `EU_STRICT_POLICY` (TypeScript):
  hybrid suites whose components ECCG ACM v3.0 lists; refuses `0x0103` (SLH-DSA-128s) and the standalone
  `0x0003`/`0x0105` with `POLICY`. Default policy unchanged. `SUITE_REGISTRY.json` gains the `eu-strict` membership.
  API snapshot: `api/ts-surface.txt` adds `EU_STRICT_POLICY`; `api/c-abi.txt` now also lists `uvpq_lms_verify_hss`
  (added 2026-12-27, snapshot had not been refreshed).
- **KEM combiners against ECCG ACM v3 section 3.9 (2026-12-27).** `docs/EU_PROFILE.md` checks the `0x0001`,
  `0x0002` and `0x0004` combiners against ACM v3 section 3.9, SP 800-227 sections 4.6.2/4.6.3 and SP 800-56C Rev. 2
  section 4.1 (primary documents). All three have the one-step shape (SHA3-256 over both secrets and fixed-length
  context), but none has the SP 800-56C counter prefix, so byte-for-byte conformance is not claimed. No code change.
- **Composite X.509 (2026-12-27).** `uvpq-pki::x509` also checks certificates signed with id-MLDSA65-Ed25519-SHA512
  (RFC 10073; both components must verify) through `uvpq::composite`, and adds `verify_self_signed_end_entity` for
  self-signed certificates that are not a CA. Tested against the RFC 10073 Appendix E example certificate. Other
  composites (ECDSA, RSA, Ed448) are refused as unsupported.
- **HSS/LMS verification in C and Java (2026-12-27).** New optional Rust feature `lms` in `uvpq-ffi`:
  `uvpq_lms_verify_hss` (C ABI, declared in `uvpq.h`) and the JNI entry behind `UvPq.lmsVerifyHss`; the Java
  provider registers `KeyFactory`/`Signature` `HSS/LMS` (verification only). Same limits as `uvpq-pki`: H5/H10 only.
  Tested against RFC 8554 Appendix F in Rust (C ABI) and Java, cross-checked with the JDK's own HSS/LMS verifier.
  The default build (no `lms`) is unchanged.
- **JCA/JCE provider for Java (2026-12-27, preview).** `com.unitedvaluta.pq.jca.UvPqProvider` ("UVPQ") over the
  JNI binding: KeyPairGenerator, KeyFactory, `javax.crypto.KEM` (Java 21+, X-Wing and MLKEM1024-P384) and Signature
  (the three UVPQ-SIG suites, context required). X-Wing keys as X.509/PKCS#8 with id-XWing
  (draft-connolly-cfrg-xwing-kem-11); other suites keep raw / UV-PQ object encodings and get no invented OID.
  Multi-release jar configured (KEM in `src/main/java21`), not yet built with Maven. `UvPqProviderTest`: 102 checks
  green with JDK 21 on Windows.
- **New crate `uvpq-pki` (2026-12-27, verification only, `publish = false`).** `lms::verify_lms` / `verify_hss`
  (RFC 8554, for firmware signatures) through the pinned `lms-signature 0.1.0-rc.2`: LM_SHA256_M32_H5 and H10 with
  every LM-OTS W; H15/H20/H25 and the SP 800-208 sets are refused as unsupported (the crate cannot build them yet).
  `x509::verify_issued_by` / `verify_self_signed`: ML-DSA-65/87 certificate signatures (RFC 9881, pure ML-DSA,
  empty context) through the uvpq libcrux backend, with strict DER, matching algorithm fields, issuer name and
  CA checks. No validity dates, path validation or revocation: left to the caller. Tested against RFC 8554
  Appendix F and RFC 9881 Appendix C.3. No signing, no XMSS (only pre-release crates exist).
- **Zeroization audit (2026-12-27).** `encapsulate_derand` in `kem` (X-Wing), `mlkem1024`, `mlkem1024_p384` and
  `frodo1344_mlkem1024_p384` now return the shared secret as `Zeroizing<[u8; 32]>` instead of copying it out of the
  wrapper into a bare array (which could leave unwiped copies on the stack). Source-compatible for callers that index
  or compare by slice. New `tests/secret_types.rs` fails to compile if `SecretKey`, `Keyring`, `Opened` or an ML-KEM
  `DecapKey` ever gains `Clone` or `Debug` (checked: the same test refuses `PublicKey`, which has both).
- **Timing and Python binding, local run (2026-12-27).** `examples/ct_check.rs` classes 1-13 on Windows x86_64
  (n = 3000): all |t| < 10; classes 11-13 ran for the first time. Python binding: 8/8 tests against the freshly built
  `uvpq_ffi.dll`; also .NET 8 9/9, .NET Framework 4.8 9/9, PHP 8.4 8/8, Ruby 3.4 8 runs / 106 assertions.
- **Property tests (2026-12-27).** `tests/properties.rs` (Rust API, all KEM and signature suites) and
  `uvpq-ffi/tests/properties.rs` (C ABI, including NULL pointers and wrong lengths); reproducible generator, no
  new dependency. Green locally on Windows.
- **ACVP against the shipping backends (2026-12-27).** `tests/acvp_shipping.rs` runs the NIST ACVP-Server files
  against libcrux-ml-kem and libcrux-ml-dsa (the code UV-PQ ships), not only the RustCrypto crates of
  `examples/acvp.rs`. Local run, ACVP-Server @ 3adf0837: 390 cases checked, 0 failed (ML-KEM 140, ML-DSA 250);
  `examples/acvp.rs` on the same files: 852 passed, 0 failed. Dev-only `acvp` feature of libcrux-ml-dsa.
- **SecP256r1MLKEM768 (2026-12-27).** Third RFC 10024 group (0x11EB) in `tls_hybrid` and the OpenSSL provider;
  RustCrypto `p256` =0.14.0. Unit-tested on Windows; libssl interop not yet run.
- **Lab round 30 LOWs (2026-12-24).** The verify-twice scan treats a write to a subregister (eax, cl, r8d ...) as a
  write to the full register. The divide exception pins the element type and fails unless the number of exempt
  divides equals the reviewed count per target (2 on arm opt-level s, else 0).
- **Divide scan triage (2026-12-24).** On arm at opt-level s the KyberSlash-class scan found two `udiv` in core's
  `Zip::new` over slice `Chunks`/`ChunksMut`, instantiated by RustCrypto ml-kem 0.3.4 (not the shipping libcrux
  backend). The machine code divides the slice length by the chunk size (public lengths, zero-checked). That exact
  constructor shape is now listed as a reviewed exception; every other divide in ML-KEM code still fails the gate.
- **Lab round 29 LOWs (2026-12-24).** The verify-twice scan drops a holder on any write to it and clears all
  caller-saved registers after each call (fail closed). Suite revocation refuses a stored statement whose sequence
  differs from the stored sequence (23 vectors).
- **Lab round 28 (2026-12-24).** The verify-twice scan counts an indirect call only when its target provably holds
  the backend address, with a second control (one backend call plus an unrelated indirect call must be rejected).
  `verifyRevocation`/`verify_revocation` take the previous statement from the stored state instead of an optional
  argument that a caller could forget. More revocation vectors (root-set version, size limits, reason, empty and
  unassigned ids). `VERIFICATION_BOUNDARY.md`: exactly four qualified labels (formally verified (code) / model
  verified (design) / tested / assumed), suite revocation is tested, and the ECC section attributes each report to
  its source.
- **Suite revocation in Rust (2026-12-24).** Port of the signed suite revocation (`release::verify_revocation`,
  `apply_revocation`) with the same canonical bytes and rules as TypeScript; 23 cross-implementation vectors
  (`vectors/uvpq-suite-revocation-vectors.json`) must give the same accept or refuse class in both.
- **ECC exposure table (2026-12-24).** `VERIFICATION_BOUNDARY.md` lists, per suite, what remains if every elliptic
  curve falls. The reported AI-found weakness in elliptic curves is **unconfirmed**; no suite rests on a curve alone.
- **Verification boundary (2026-12-24).** `VERIFICATION_BOUNDARY.md` labels each part of the Rust core as formally
  verified (code, Kani within bounds), model verified (design, named model; code conformance only tested), tested, or
  assumed (named third-party source). `tools/boundary_gate.py`
  fails CI when production code in `rust/uvpq/src` gains an `unsafe`, `unwrap`, `expect`, `panic!`-family macro or
  `admit`/`assume`; baseline 0 / 32 / 21 / 0 / 0, with negative controls in `tools/test_boundary_gate.py`.
- **Rust fault tests (2026-12-24).** T-HEDGE-1 (repeated signatures differ in the PQ part, for 0x0101, 0x0102,
  0x0105, 0x0103 and composite; the deterministic Ed25519 half is the negative control) and T-VAS-SLH (a flipped
  SK.seed, PK.seed or PK.root is refused, SK.prf stays valid; pure ML-DSA-87 too), as in TypeScript.
- **Double PQ verify in Rust (2026-12-24).** Every ML-DSA and SLH-DSA verification in the Rust core runs twice
  (`pq_verify_twice`, the second run through `black_box`) and both must accept, as `pqVerifyTwice` already does in
  TypeScript. A fault-hardening measure against a single glitched check, not a claim of fault resistance.
- **Constant-time scan, correction (2026-12-24).** The T-NODIV negative control added on 2026-12-23
  (`uvpq_nodiv_control` in rust/ct-valgrind) did not compile (edition 2024 needs `#[unsafe(no_mangle)]`), so the
  KyberSlash-class scan results before this fix had no working control. Fixed; the control now runs first and is
  found.
- **Double verify checked in machine code (2026-12-24).** `tools/verify_twice_scan.py` reads the disassembled
  release build and requires two backend-verify calls in every ML-DSA and SLH-DSA verify wrapper; a one-call control
  function must be rejected first.
- **Formal models, correction (2026-12-24).** A syntax error in `formal/uvsm_hs.pvl` meant the six handshake design
  models never ran; their results exist only since run 51462697147. The twelve deniable ratchet design models have no
  result yet (they do not terminate) and run outside the gating job, in `formal-research`. No query was changed.
- **ML-DSA passkeys (experimental, 2026-12-16).** TypeScript `coseKeyMlDsa` / `parseCoseKeyMlDsa` (RFC 9964 COSE_Key,
  key type AKP, alg -48/-49/-50) and `verifyAssertionMlDsa` (WebAuthn assertion: type, challenge, origin, rpIdHash,
  UP/UV, counter, ML-DSA signature). The WebAuthn mapping is an individual draft; no FIDO certification is claimed.
  API: six new exported names.
- **Supply chain.** `tools/deps-floor.py` in the supply-chain workflow: the libcrux crates that carry cryptography
  must be at least 0.0.7 (fixes for IACR ePrint 2026/192 / CVE-2026-76234 are not all listed in RustSec).
- **Red-team fixes (2026-12-16).** `open` refuses legacy v1 envelopes (not key-committing) unless `allow_v1` /
  `allowV1` is set: Rust, TypeScript, the C ABI (`UVPQ_OPEN_ALLOW_V1`) and every binding (Python, Go, Dart, JVM,
  Swift, WASM; JNI `open` now takes int flags).
  Hybrid KEM combiners return a zeroizing value. SPEC: unsigned-envelope rule and the X-Wing low-order interop
  difference written down. **Breaking:** Rust `OpenOptions` has a new field `allow_v1`; reading v1 now needs the
  opt-in in every language.
- **Signed suite revocation (deny-list)**: `ts/tools/suite-revocation.ts`, k-of-n release roots, monotonic and cumulative,
  applied on top of any Policy; 72-hour drill procedure in `CRYPTO_AGILITY_RUNBOOK.md` §F (tests 5/5, TypeScript only).
- **ML-KEM backend: libcrux-ml-kem 0.0.12** (Cryspen; portable + AVX2 field arithmetic, NTT, serialization and the
  generic algorithms formally verified with hax + F*) replaces RustCrypto `ml-kem` inside the library for X-Wing,
  MLKEM1024-P384, pure ML-KEM-1024 and the FrodoKEM hybrid (`rust/uvpq/src/mlkem_backend.rs`). Outputs are
  byte-identical (FIPS 203 is deterministic for fixed seeds; difftest-libcrux checks it per round). libcrux has no
  zeroize, so the wrapper wipes the stored private key itself. RustCrypto `ml-kem` remains for the ACVP wrapper and
  as the differential reference. **ML-DSA-65/87 likewise moves to libcrux-ml-dsa 0.0.12** (field arithmetic, NTT and serialization hax/F*-verified;
  `rust/uvpq/src/mldsa_backend.rs`, hedged signing, expanded key wiped after use). SLH-DSA, FrodoKEM, P-384 and
  X25519/Ed25519 stay on their current backends (no formally verified Rust implementation to adopt).
- **Zeroization fix**: `ml-kem`, `ml-dsa` and `slh-dsa` are now built with their `zeroize` feature; without it they
  left secret state (ML-DSA seed xi, expanded key) in freed memory. Found by the heap zeroization test on CI.
- **Bindings: Python (ctypes), Go (cgo), Swift (SwiftPM)** over the C ABI, tested against the same vectors as Dart/JVM
  (`bindings/README.md`, CI `bindings`). Written; the Python pure tests run locally, the library tests run only in CI.
- **Fuzzing**: cargo-fuzz targets per API (envelope, signature, key decoders, protected keys, raw KEM) with a seed corpus
  generated from the shared vectors (`tools/make-fuzz-corpus.py`), RustCrypto-vs-libcrux differential targets for
  ML-KEM-768/1024 and ML-DSA-65/87, Wycheproof for AES-256-GCM / HKDF / X25519 / Ed25519 / ECDH P-384 (CI `fuzz`).
- **Side channels**: constant-time run extended (AES-GCM decrypt incl. forged tag, SHA3-256 combiner input, `subtle`
  equality; ML-DSA-65 signing informational); heap zeroization test with positive control; `SIDE_CHANNELS.md`.
- **Hardware keys**: Swift bridge over `uvpq_hw_callbacks`; why the classical half cannot sit in StrongBox / Secure
  Enclave as specified (`platform/README.md`).
- **Performance**: measured-only harness (`perf.rs`, libcrux backend timings, CI `bench`); `PERFORMANCE.md`. No numbers yet.
- **Crypto agility**: `CRYPTO_AGILITY_RUNBOOK.md`, executed by `ts/test/agility.test.ts` (2/2 pass).
- **KEM ciphertext byte sweep** for all KEM suites (`ts/test/kem-sweep.test.ts` 3/3 pass; Rust in CI).
- **Research round 2026-12-09**: an internal research note of 2026-12-09 (sources dated), threat-model residuals.
- All Rust/Go/Swift additions above are written but not yet compiled or run (no local toolchain; CI after a push).
- **Release verification: minimum root quorum** (2026-12-10). `verifyRelease({ minQuorum })` / Rust
  `VerifyArgs::min_quorum` refuse a root set whose k is lower (`QUORUM`); both CLIs default to `--min-quorum 2`, so a
  single root key cannot certify release keys outside a LAB (`--min-quorum 1`). The C ABI is unchanged (k of the
  pinned set). 2-of-3 roots (SLH-DSA-256s+Ed25519) over a ML-DSA-87+Ed25519 release key were already built; TS
  13/13; Rust and the cross-check run in CI only.
- **Log checkpoints** (SPEC §7.4, TS only): `signCheckpoint` / `verifyCheckpointChain` / `checkpointsConsistent`,
  hybrid signatures over an audit log's HMAC-chain head. 4/4 tests.
- **Wallet intents** (SPEC §7.4, TS only): `signWalletIntent` / `verifyWalletIntent`, context `uv-wallet/intent`,
  binding account, wallet, chain, operation, from, to, asset, amount, nonce (single use), ≤ 15-minute window,
  policy and the exact payload. On-chain keys and signatures unchanged. 3/3 tests.
- **KEM suite `0x0004` FRODO1344-MLKEM1024-P384** (SPEC §3.3, draft): FrodoKEM-1344-SHAKE (ISO/IEC 18033-2 Amd 2,
  RustCrypto `frodo-kem` =0.1.0) + MLKEM1024-P384 under the UK universal combiner of draft-irtf-cfrg-hybrid-kems-12;
  `Profile::DiversePq`, `Policy::diverse_pq()`; `Policy::cat5()` accepts it. FrodoKEM component pinned to the
  official KAT 0 (`vectors/frodokem1344shake-kat0.json`, `ts/tools/gen-frodo-kat-vector.ts`). Rust only; TS refuses
  it with `SUITE`. Written, not yet compiled or run.
- **TLS profile: 256-bit cipher suites only** (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`);
  `pqTlsInfo` reports the suite and `assertPqTls` refuses others. API: `PQ_TLS_CIPHERSUITES`, `PqTlsInfo.cipher`,
  `ciphers` is now a guarded option. 8/8 TLS tests pass.
- **Self-test**: ML-KEM implicit-rejection known answers (records 51, 52; 53 records in total) so the z half of the
  seed is exercised; before, a corrupted z went undetected (found by the corrupted-record test on CI).
- **Research round 2**: report claims checked against primary sources (an internal research note of 2026-12-09).
- **TLS integration** (`TLS_INTEGRATION.md`, `ts/src/tls.ts`, `ts/tools/uvpq-tls-check.ts`): `prefer` / `require`
  profiles over node:tls (OpenSSL 3.5 hybrid groups), negotiated-group check, optional channel binding (UV-PQ
  signature over the TLS 1.3 exporter). `ts/test/tls.test.ts` 7/7 on real loopback handshakes.
- **KMS integration** (`KMS_INTEGRATION.md`, `ts/src/kms.ts`): `UVPQKMS` v1 container (random KEK + existing
  KEK-protected key; KEK wrapped by a symmetric KMS key), adapters for AWS KMS, Google Cloud KMS, Vault transit,
  Azure Key Vault (A256KW only); RSA/EC wrapping refused. `ts/test/kms.test.ts` 7/7 with stand-ins, no real KMS.
- **Adoption docs**: `ADOPTION_GUIDE.md`, `docs/INTEGRATE.md` (snippets run by `ts/test/doc-snippets.test.ts`),
  `DESIGN_RATIONALE.md`, `API_STABILITY.md`; Assurance Lab report also as `report.json` + static `index.html`,
  public Pages job off until `UVPQ_LAB_PAGES` = on.
- API: added (TS) `pqTlsServerOptions`, `pqTlsClientOptions`, `pqTlsGroups`, `pqTlsInfo`, `assertPqTls`, `checkPqTls`,
  `signTlsBinding`, `verifyTlsBinding`, `PQ_TLS_HYBRID_GROUPS`, `PQ_TLS_CLASSICAL_FALLBACK`, `TLS_BINDING_CONTEXT`,
  `kmsProtectSecretKey`, `kmsUnprotectSecretKey`, `kmsRewrapSecretKey`, `kmsContainerInfo`, `awsKms`, `gcpKms`,
  `vaultTransit`, `azureKeyVault`, types `PqTlsInfo`, `PqTlsMode`, `TlsRole`, `KmsWrap`; new error code `TLS`.
  No removals. API surface now snapshotted (`api/`).
- **ACVP module wrapper** (`uvpq-acvp-wrapper`, feature `acvp-wrapper`, not part of the library API): speaks
  BoringSSL acvptool's subprocess protocol for SHA2-512, SHA3-256, SHAKE-256 (incl. Monte Carlo), AES-256-GCM,
  HKDF-SHA-512, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA verify, Ed25519 and ECDH P-384; refuses to answer if the
  power-on self-tests fail; tests check its answers against the OpenSSL-made known answers. CI: `acvp-wrapper`
  (tests + offline `acvptool -regcap`); `assurance-lab/acvp-demo.sh run` does a full NIST demo session once
  credentials exist. Written, not yet compiled (no local build; CI after push).
- **UV-PQ Assurance Lab** (`assurance-lab/`): one public, attested report per commit over all lab workflows
  (`ts/tools/assurance-report.ts`, tested: PASS only for a green run at the same commit, NOT_RUN / NOT_CONFIGURED
  never upgraded); NIST ACVTS demo job prepared but NOT_CONFIGURED (credentials + module wrapper open). Self-tested,
  not a validation. Validation routes: an official FIPS 140-3 validation needs an independent NVLAP lab; free
  external audit routes checked (nothing sent).
- **Packages release-ready, not published.** Complete metadata for npm (`publishConfig.provenance`), crates
  (`uvpq`, `uvpq-ffi`), pub and a new Maven POM (`com.unitedvaluta:uvpq`); `ts/tools/check-release.ts` (+ test)
  enforces one version, complete metadata, no forbidden claims and the publish guards; `publish/workflows/release.yml`
  (manual, dry run by default) builds all packages, writes CycloneDX SBOMs and a Sigstore build-provenance
  attestation; real publishing needs the maintainers' approval of a protected environment. `RELEASE.md`.
- **Code-level proofs (Kani), written, not yet run.** Seven harnesses on the real Rust functions
  (`formal/KANI.md`): STREAM nonce injectivity; STREAM framing (round trip, truncation, extension, reordering) for
  every length up to 4 chunks + 1 over an ideal AEAD; HKDF label separation; stanza AAD / key-wrap info
  injectivity; X-Wing combiner input = draft-11 layout; X-Wing length checks panic-free; strict decoder panic-free
  and bounded. CI job `publish/workflows/kani.yml`. Refactors for the proofs (behaviour unchanged, covered by the
  existing vectors): `record_ok` shared by both STREAM readers, `combine_preimage` in X-Wing.
- **FIPS 140-3 readiness (not a validation).** Power-on known-answer self-tests for every algorithm (SHA3-256,
  SHA-512, SHAKE256, HKDF-SHA-512, AES-256-GCM, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA-SHA2-128s/256s, Ed25519,
  X25519, P-384), run once per process before any C ABI call with a permanent error state on failure
  (`uvpq::selftest`, `uvpq_selftest()`); known answers computed by OpenSSL 3.5, checked against RustCrypto; a test
  proves every one of the 51 records is checked. Pairwise consistency tests on key generation (SLH-DSA excepted,
  documented). `SELF_TESTS.md` and a draft security policy (concept,
  not published: boundary, algorithms,
  non-approved parts, SSPs, gaps: integrity test, signing CASTs, DRBG). No lab engaged; UV-PQ is not validated.
- **Pure PQ suites (SPEC §3.0), opt-in.** KEM `0x0003` pure ML-KEM-1024 and SIG `0x0105` pure ML-DSA-87, no
  classical component: the CNSA 2.0 end state. Not in the default policy (hybrid stays the default); readers opt in
  with `CNSA2_POLICY` / `Policy::cnsa2()` / C `uvpq_verify_cnsa2`; profile `PURE_PQ` / `Profile::PurePq`. TS
  (tested), Rust and C ABI (CI), cross-language vector `vectors/uvpq-pure-pq-vectors.json` (TS writes, Rust reads).
  Opening a `0x0003` envelope through the C ABI is not available yet. Test ids for "unknown KEM suite" moved from
  `0x0003` to `0x00ff`.
- **Hardware-wrapped secret keys (SPEC §8 method 3).** A secret key object is sealed under a random DEK that a
  non-exportable hardware key wraps (Android StrongBox/TEE Keystore, Apple Secure Enclave). The blob binds the
  platform byte and key alias; the wrap is self-checked at protect time; every host error fails closed (`KEY`), with
  no fallback to software. Rust `Protector::Hardware(&dyn HardwareWrap)`, TypeScript `{ hardware: HardwareWrap }`,
  C ABI `uvpq_protect_hw` / `uvpq_unprotect_hw` with `uvpq_hw_callbacks`, JNI `UvPq.protectWithHardware` /
  `unprotectWithHardware` with `UvPqHwCallback` (synchronous JVM callback). Reference host code in `platform/`.
  Cross-language vector `vectors/uvpq-hwwrap-vectors.json` (TS writes, Rust opens). Tested with software doubles
  only; **no run on a real phone yet**.
- **Provenance statements (SPEC §7.4).** Signed AI tool-call statements in a SHA-512 hash chain (agent, session,
  sequence, tool, hashes of input and output, time, previous link) and signed media / site manifests (media type,
  size, content hash, publisher, time, assertions). Reserved contexts `uvpq-provenance/*`. Rust `uvpq::provenance`,
  TypeScript (byte-identical, vectors `vectors/uvpq-provenance-vectors.json`), C ABI `uvpq_provenance_*`.
  Not wired into any product.
- **`verify_many` / `verifyMany`.** Verify one (context, message) against many signers, e.g. consensus votes; one
  boolean per item, a malformed or swapped signature is `false`, a reserved context is an error. Rust runs batches
  in parallel across cores; TypeScript is sequential. C ABI `uvpq_verify_many` (framed lists, one byte per item;
  a malformed public key is 0), Dart `verifyMany`, JVM/Android `UvPq.verifyMany` (JNI), WASM `verifyMany`. SPEC §5.2.2
  (API only; no format change). Quorum rules stay with the caller.
- **Formal:** ProVerif model of provenance statements (`formal/provenance.pvl`): accepted tool calls, two-step
  chains and media manifests were really issued; the sanity scenarios (no context separation, leaked key) fail as
  they must. 21 scenarios in CI.
- **Fuzzing:** adaptive structure-aware fuzzer (`tests/fuzz_adaptive.rs`): grammar-aware length fields, format
  dictionary, cross-type splicing, error-novelty feedback; 8 targets including hardware-protected keys and
  provenance statements; 0 accepted mutants in 3 x 30 000 iterations per CI run.
- **Differential oracle:** libcrux (hax/F*-verified arithmetic) compared byte for byte with the RustCrypto backend
  for ML-KEM and ML-DSA (`rust/difftest-libcrux`). libcrux is a test oracle, not the production backend.
- **Reproducible builds** in CI: WASM, static library and shared library byte-identical across two builders.
- **Constant-time taint check:** coverage and gaps documented in `rust/ct-valgrind/Cargo.toml`. ML-DSA and SLH-DSA
  signing are not covered by this method (it cannot tell public intermediate values from secrets); an SLH-DSA
  reproducer is kept (`uvpq-ct-valgrind slh`). This is a method limit, not a found leak.
- **Measurements:** vote certificate for suite `0x0102` (`tests/vote_cert_bench.rs`, CI): n = 10 signatures =
  47 340 bytes, `verify_many` 2.49 ms on a 4-core CI runner (runner numbers, not production hardware).
- Docs: `DEVELOPER_GUIDE.md` sections for hardware-wrapped keys, provenance and verifyMany (snippets kept working by
  `ts/test/guide-snippets.test.ts`); `THREAT_MODEL.md` A10 (storage thief) and A11 (forged agent/publisher records);
  `platform/README.md`.
- Supply chain: serde 1.0.229 (yanked serde_core) → 1.0.230.

## 0.1.0-preview.9 — 2026-12-08
- **Release signing: k-of-n root set** (no single person can certify a release key). Verifiers pin a root set
  `{version, k, roots: [0x0104 keys]}` (2-of-3 recommended; `k = 1, n = 1` still works for LAB). A release key is
  valid only when at least `k` DISTINCT pinned roots each signed the same release-key statement (canonical JSON
  `uv-release-key/1`, context `uv-release/release-key`, with proof of possession by the release key under
  `uv-release/release-key-pop`). Duplicates, roots outside the set and other contexts do not count. Changing the root
  set needs `k` roots of the OLD set (context `uv-release/root-set`) and exactly version + 1.
  - New exit code **12** = root quorum not met; exit 11 now also covers a root set older than one already seen
    (the state file records `rootSetVersion`; preview.8 state files read as version 0).
  - `release-sign.ts`: new `rootset` and `rootset-update` commands; `certify` makes the statement (release-key
    holder) or, with `--in`, adds one root's signature (refuses a second signature by the same root); new `merge`;
    `sign` and `verify` take `--roots` (and `--root-update`, repeatable) instead of `--root`.
  - **Breaking** against preview.8: `.uvpqrot` single-root statements and `--root root.pk` are gone (no production
    release keys existed). UV-PQ objects, envelopes, signatures and all vectors are unchanged.
- **Native release verifier** for updaters without Node: Rust `uvpq::release` (`verify_release`, strict canonical
  parsers, state file), example `release_verify` (same arguments and exit codes as `release-sign.ts verify`, writes a
  byte-identical state file), and the C ABI `uvpq_release_verify` with `UVPQ_RELEASE_*` codes in `uvpq.h` (for the
  Dart, JVM, Swift and C/C++ bindings; no binding wrappers yet). No new crates.
- Fixes in the TS verifier, so both languages agree: an impossible `createdAt` such as month 13 is now exit 2 (was an
  uncaught exception, exit 1); `--max-age-days` must be a plain decimal (anything else is exit 1, was silently no
  limit); state files with a `channels` array or non-string digests are refused as corrupt.
- Tests: TS `test/release-sign.test.ts` (12 tests: 2-of-3 OK, 1-of-3 / duplicate / unknown root / wrong context
  refused, root-set change with 1 of old refused and 2 of old accepted, root-set rollback, canonical-form and
  tamper cases, CLI co-sign and merge); Rust unit tests for the canonical parsers (duplicate keys, key order, extra
  fields, non-canonical numbers, dates, paths, state file) plus `tests/release.rs`; C ABI `uvpq-ffi/tests/release.rs`;
  CI job `release`: TS makes keys, root set, co-signed statement, root-set update and manifests, and the TS and Rust
  verifiers must return the expected code and leave identical state files in 22 cases.

## 0.1.0-preview.8 — 2026-12-08
- **Release and update signing** (migration-plan item 2.1): tool `ts/tools/release-sign.ts`
  (`keygen` / `certify` / `sign` / `verify`), built only on the existing `sign` / `verify`, rotation statements
  and `protectSecretKey`. No change to objects, envelopes or signatures; all vectors unchanged.
  - Chain: offline root `0x0104` (SLH-DSA-SHA2-256s + Ed25519) → rotation statement with proof of possession →
    release key `0x0102` (ML-DSA-87 + Ed25519) → detached `.uvpqsig` over the manifest, context
    `uv-release/manifest`. Verifiers pin the root only.
  - Manifest: canonical JSON, fixed key order (`product, version, channel, files[{path, size, sha256, sha3_512}],
    createdAt, sequence`), strict parse (bytes must equal the canonical re-encoding), safe relative paths,
    case-insensitive uniqueness.
  - `verify` refuses: wrong root, unsigned/wrongly signed statement, bad manifest signature, any file
    size/SHA-256/SHA3-512 difference, lower sequence (rollback), same sequence with other content (replay), the
    already-accepted manifest (not newer), product/channel mix-up, stale or future-dated releases
    (`--max-age-days`), and an older release-key statement after a newer one was seen. Exit codes 0–11 are
    documented (DEVELOPER_GUIDE, tool header). The state file advances only after every check passed and fails
    closed when corrupt.
  - `keygen` writes secret keys only Argon2id-protected and refuses paths inside a git work tree.
  - Sizes: signature 4,739 bytes; root → release-key statement 37,416 bytes.
  - Tests: `test/release-sign.test.ts` (10 tests, generated keys only) and a named CI step. CI holds no signing key.

## 0.1.0-preview.7 — 2026-12-08
- **Streaming seal/open for multi-GB data** (SPEC §6.2; migration-plan item 1.1, mail backups). No wire-format
  change: the §6 STREAM payload already authenticates every record and marks the final one, so a streamed envelope
  is byte-identical to the in-memory v2 `seal` and both openers read both outputs. Memory is bounded by about two
  64 KiB chunks.
  - TS: `sealStream(source, { context, recipients })`, `openStream(source, openOptions)` (async generators over any
    byte iterable, e.g. a Node stream), `sealFile` / `openFile` (output appears under its name only after success).
    Tool `ts/tools/uvpq-file.ts` (`keygen` / `seal` / `open` / `kids`).
  - Rust: `seal_stream(Read, Write, &SealOptions)`, `open_stream(Read, Write, &OpenOptions)`; example `stream` with
    the same flags as the TS tool.
  - v2 and unsigned only: the streaming writer refuses a signer (`ENCODE`), the streaming reader refuses signed (`DECODE`)
    and v1 (`VERSION`) envelopes. Truncation, reordering and appended data are refused with the same error code as
    the in-memory `open`. Plaintext chunks are released after they authenticate; callers must discard the output
    unless the open completed (the file helpers do this).
  - Internal refactor: in-memory `seal` and the streaming writer share one payload writer; `open`, `rewrap` and
    `openStream` share one DEK-recovery routine. All existing vectors unchanged.
  - Tests: TS `test/stream.test.ts` and Rust `tests/stream.rs` + a unit test (byte identity for sizes 0 … 3×64 KiB+5
    and arbitrary input splits, interchangeability, 14 tamper cases, refusals); CI job `stream`: TS ↔ Rust both
    directions at 7 sizes, and a 1 GiB run both directions with peak-RSS limits and tamper refusal at full size.

## 0.1.0-preview.6 — 2026-12-07
- **Raw KEM in the C ABI and all bindings** (protocol building block, e.g. a messaging handshake), suites `0x0001`
  X-Wing and `0x0002` MLKEM1024-P384 only. C: `uvpq_kem_generate_raw`, `uvpq_kem_generate_derand`,
  `uvpq_kem_encapsulate`, `uvpq_kem_decapsulate`; Dart `kemGenerateRaw / kemPublicFromSeed / kemEncapsulate /
  kemDecapsulate`; same names in WASM and JVM (`UvPq.kem*`). Keys here are RAW (secret = 32-byte seed, public = raw
  encapsulation key), not UV-PQ objects; lengths are checked, decapsulation keeps implicit rejection.
- **New vectors** `vectors/hpke-pq-05-kem-vectors.json`: draft-ietf-hpke-pq-05 Appendix A at the KEM layer. HPKE KEM
  `0x0051` = UV-PQ `0x0002` and HPKE KEM `0x647a` = UV-PQ `0x0001` (public key and shared secret byte-exact in TS,
  Rust, WASM, Dart). This shows KEM equality only; UV-PQ envelopes are not HPKE.
- No change to objects, envelopes or signatures; all existing vectors unchanged.

## 0.1.0-preview.5 — 2026-12-07
- **TS: SLH-DSA secret keys are checked on import** (suites `0x0103`, `0x0104`; closes the TS side of attack-lab
  F-10). `decodeSecretKey` / `unprotectSecretKey` recompute PK.root from SK.seed and PK.seed exactly as FIPS 205
  `slh_keygen_internal` (Alg. 18: `xmss_node` over `wots_pkGen`, SHA2 instantiation) on node:crypto SHA-256/SHA-512
  and refuse a mismatch with `KEY` (`SLH-DSA secret key inconsistent (PK.root)`), as Rust already did. OpenSSL 3.5
  imports such keys without the check. Cost: one SLH-DSA top-tree computation per import (comparable to a keygen;
  about 1 s on a slow laptop). Freshly generated keys are not re-checked. Regression test with a corrupted PK.root.
- **Timing check** (`rust/uvpq/examples/ct_check.rs`, informational, CI rust job + platforms matrix): new classes
  for KEM `0x0002` MLKEM1024-P384 decaps (valid vs ML-KEM-invalid ciphertext, two valid ciphertexts, two secret
  keys) and for envelope v2 open (DEK unwrapped, key commitment wrong in the first vs the last byte). The rust job
  now uploads its timing output as an artifact too (`timing-ubuntu-latest`).
- No wire-format or API change; all vectors unchanged.

## 0.1.0-preview.4 — 2026-12-07
- **Envelope format v2 — key-committing, now the default** (SPEC §6.1, fixes attack-lab F-01). The core gains
  `commitment = HKDF(DEK, SHA3-256(core up to the salt), "UVPQ-v2-COMMIT\0", 32)`; header version byte = 2
  (kind `0x10` only), labels `UVPQ-v2-WRAP\0` / `UVPQ-v2-PAYLOAD\0`. Because `coreHash` covers the commitment,
  it is bound into every stanza, the payload key and the sender signature. Every recipient (and `rewrap`)
  accepts a data key only if it reproduces the commitment (constant time) and authenticates the first payload
  record, so one envelope gives all recipients the same plaintext or an error. Overhead: 32 bytes per envelope.
  Construction: key commitment in the style of Albertini et al. (USENIX Security 2022) / AWS Encryption SDK
  message format v2; rationale and further citations in SPEC §6.1.
- v1 envelopes stay readable unchanged (all v1 vectors pass). Writing v1 is **deprecated**: TS
  `seal(..., { version: 1 })`, Rust `seal_v1`. C ABI, WASM, Dart and JVM write v2 only (no API change there).
  `rewrap` keeps the envelope version. New: TS `EnvelopeVersion`, `envelopeVersion()`, `Opened.version`;
  Rust `ENVELOPE_V1`/`ENVELOPE_V2`, `envelope_version()`, `Opened::version`.
- Vectors: `uvpq-v1-vectors.json` extended with six `v2-*` envelopes (incl. MLKEM1024-P384 and mixed-suite signed);
  no existing object changed. New `uvpq-keycommit-vectors.json`: the F-01 attack envelope (malicious sender) —
  v1 opens to two different plaintexts (documented legacy behaviour), v2 opens for the committed recipient and
  fails with `AUTH` for the other (X-Wing and MLKEM1024-P384 recipients). TS and Rust regression tests, Rust<->TS
  interop (now v1 + v2 both directions) and both fuzzers cover v1 and v2.
- TS `rewrap` now wraps new stanzas under the caller's policy (as Rust already did; attack-lab F-11).

## 0.1.0-preview.3 — 2026-12-07
- **KEM suite `0x0002` = MLKEM1024-P384** (`UVPQ-KEM-MLKEM1024-P384`): ML-KEM-1024 (FIPS 203) + P-384, exactly as
  draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3 (CG framework of draft-irtf-cfrg-hybrid-kems-12, SHA3-256 C2PRI
  combiner, SHAKE256 PRG). Seed 32 B, public key 1665 B, ciphertext 1665 B, shared secret 32 B. Pinned to draft
  revision -04, which can still change before it becomes an RFC (a changed RFC gets a new id). TS (OpenSSL 3.5),
  Rust (RustCrypto `ml-kem` + new dependency `p384` 0.14.0, audit status unverified), C ABI, WASM, Dart, JVM.
  In the default policy. All 10 Appendix B.3 vectors pass byte for byte (Rust: keygen, deterministic encaps,
  decaps; TS: keygen, P-384 ciphertext half, decaps).
- Corrected: `0x0002` was reserved as "ML-KEM-1024 + X25519", which no standard defines; it was refused by
  every earlier version, so no object with that meaning exists.
- **Profiles** (SPEC §3.1): `LONG_LIVED` = KEM `0x0002` + SIG `0x0102` (roots: `0x0104`) for data at rest, backups,
  mail store, cloud objects, rotation statements and identity/authority keys; `INTERACTIVE` = `0x0001` + `0x0101`.
  TS `Profile`, `profileSuites`, `generateKemKeyForProfile`, `generateSigKeyForProfile`; Rust `Profile`,
  `generate_kem_key_for`, `generate_sig_key_for`, `generate_kem_key_suite`; C ABI `uvpq_kem_generate_suite`;
  WASM/Dart/JVM `generateKemKey(suite)`. Existing defaults are unchanged (`generateKemKey()` is still X-Wing).
- Vectors: new `vectors/mlkem1024-p384-draft04-vectors.json`; `uvpq-v1-vectors.json` extended with `carol_kem`
  (`0x0002`) and two envelopes (one mixed X-Wing + MLKEM1024-P384, signed); no existing object changed.
  Rust<->TS interop, the TS and Rust fuzzers and the bindings' tests now cover `0x0002`.
- New signature suite `0x0104` SLH-DSA-SHA2-256s + Ed25519 for long-lived roots of trust (TS, Rust and
  bindings; in the default policy). Vector file extended with one key and two signatures; no existing object changed.
- Rust: SLH-DSA secret keys are checked on import (PK.root recomputed from the seeds).

## 0.1.0-preview.2 — 2026-12-07
Hardening after our own attack-lab review (no change to the wire format; all v1 vectors still pass).
- `open()`/`rewrap()`: an injected recipient stanza can no longer block opening or make a key migration wrap
  the wrong data key; a data key is only accepted if it authenticates the payload.
- `open()`: passing `signers` now requires a signature (opt out with `requireSignature: false`).
- Contexts: compared as bytes; ill-formed strings and invalid stored UTF-8 are refused; envelope contexts are
  capped at 245 bytes; `uvpq-rotation` and `uvpq-seal/*` are reserved for the library.
- Protected keys: Argon2id parameters range-checked on protect and open (19 MiB..1 GiB, 2..10 passes,
  1..8 lanes); KEK length checked on unprotect.
- Rotation statements: reason, time order and header suite are validated.
- Challenge round 1: checker fixed and C4 replaced by a signed target (see challenge/RULES.md, Errata).
- Documented (SPEC §6): v1 envelopes are not key-committing; a v2 envelope will add a key commitment.
- Rust core, C ABI, Dart, JVM, WASM: same rules. C ABI `uvpq_open(require_signature)`: 0 = default (signers given => signature required), 1 = always, 2 = allow unsigned.

## 0.1.0-preview.1 — 2026-12-07
First public preview.
