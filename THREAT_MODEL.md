# UV-PQ v1 — Threat model

Status: draft, 2026-12-07. Built on NIST FIPS 203/204/205; not yet externally audited.

## Assets
1. Confidentiality of stored and transmitted content (messages, mail, files, backups, cloud objects).
2. Authenticity of identities, tokens, releases/updates, wallet and treasury instructions.
3. Secret keys (at rest, in memory, in backups).
4. Long-term archives (they must stay confidential for decades).

## Adversaries
| # | Adversary | Capability | In scope |
|---|---|---|---|
| A1 | **Harvest-now-decrypt-later** | records ciphertext today, gets a large quantum computer later | yes — primary driver |
| A2 | Active network attacker | modifies, drops, replays, reorders, truncates traffic | yes |
| A3 | Malicious storage/server operator (incl. a compromised UV server) | reads and alters stored objects; serves wrong keys | yes (with key transparency at the app layer) |
| A4 | Future cryptanalysis of ONE family | breaks lattices **or** elliptic curves, not both | yes — reason for hybrid |
| A5 | Malicious recipient | holds one valid key; forwards, re-encrypts, crafts objects | partially (see Residual) |
| A6 | Downgrade attacker | tries to make a peer use a retired/weak suite | yes |
| A7 | Malformed-input attacker | crafts objects to crash, exhaust memory, or confuse parsers | yes |
| A8 | Local side-channel observer (timing) | measures operation timing remotely or locally | partly: relies on OpenSSL/liboqs constant-time code |
| A9 | Endpoint compromise (malware, root, physical seizure of unlocked device) | reads memory/keys | out of scope for crypto; handled by platform hardening docs |

## Mitigations (mapping)
- **A1**: every key exchange includes ML-KEM (FIPS 203). Stored data moves to new keys via `rewrap` without re-encryption; archives are envelope-encrypted to PQ keys. TLS profile prefers X25519MLKEM768.
- **A2**: AEAD everywhere; STREAM chunk counter + final flag → truncation/reordering/extension fail; contexts bind purpose.
- **A3**: envelopes are end-to-end; servers hold only ciphertext and public keys. Wrong-key substitution is an app-layer problem → UVChat key transparency (`uvsm_kt`), pinned release roots.
- **A4**: hybrid: X-Wing (ML-KEM-768 + X25519) or, for long-lived data, MLKEM1024-P384 (ML-KEM-1024 + P-384, category 5); signatures require BOTH ML-DSA/SLH-DSA AND Ed25519 to verify. Two PQ families available (lattice ML-DSA, hash-based SLH-DSA) so roots can avoid lattice-only risk.
- **A5**: signed seal binds the signature to the envelope core (incl. random salt and, in envelope v2, the key commitment), so content cannot be re-sent under a new envelope without the signature failing; recipient-set binding is application-level (documented). Envelope v2 (default since 0.1.0-preview.4) is key-committing: a malicious sender cannot make one envelope open to different plaintexts for different recipients (attack-lab F-01); legacy v1 envelopes remain readable and do not have this property (SPEC §6).
- **A6**: one suite id per role, bound into KDF info and signatures; strict Policy allow-list; unknown suite/version/flags fail; no in-object negotiation; Argon2 cost floor in protected keys.
- **A7**: strict decoders (length caps, no trailing bytes, fixed sizes per suite), fuzzed (`ts/test/fuzz.ts`); only `UvPqError` escapes.
- **A8**: all secret-dependent arithmetic is in OpenSSL 3.5 / liboqs; UV-PQ code compares secrets with `timingSafeEqual` only and never branches on secret data except AEAD success/failure (public outcome). ML-KEM implicit rejection is kept. See `ts/tools/ct-check.ts` (indicative only).

## Residual risks / non-goals
- **Not externally audited.** Required before any claim beyond "built on FIPS 203/204/205".
- JavaScript cannot reliably wipe memory (GC copies); `wipe()` is best-effort. Native backends (Rust) should use `zeroize`.
- No forward secrecy inside a single envelope (it is a one-shot KEM to a static key). Messaging FS/PCS comes from UVSM's ratchet, not from envelopes.
- A recipient can re-encrypt the DEK to others (inherent to multi-recipient encryption without recipient-bound signatures).
- Key distribution/authenticity (which public key belongs to whom) is outside UV-PQ: KT, pinning, or PKI must supply it.
- WebPKI certificates cannot be made PQ today by UV alone; the connection layer depends on browsers/CAs.
- Quantum attacks on symmetric primitives (Grover) are covered by 256-bit keys.
