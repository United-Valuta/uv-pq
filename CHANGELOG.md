# Changelog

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
