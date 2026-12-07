# Changelog

## Unreleased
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
