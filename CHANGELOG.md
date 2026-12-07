# Changelog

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
