# UV-PQ v1 — Threat model

Status: draft, 2026-12-07; updated 2026-12-09 (toward preview.10: A10, A11, A8 evidence). Built on NIST FIPS 203/204/205; not yet externally audited.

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
| A10 | Storage thief | copies a protected key blob from a phone backup, app data or a cloud sync | yes (method 3) |
| A11 | Manipulated or impersonated AI agent / publisher | forges or edits a record of what an agent did, or a published page/file | yes (provenance statements), as far as signatures reach |

## Mitigations (mapping)
- **A1**: every key exchange includes ML-KEM (FIPS 203). Stored data moves to new keys via `rewrap` without re-encryption; archives are envelope-encrypted to PQ keys. TLS profile prefers X25519MLKEM768.
- **A2**: AEAD everywhere; STREAM chunk counter + final flag → truncation/reordering/extension fail; contexts bind purpose.
- **A3**: envelopes are end-to-end; servers hold only ciphertext and public keys. Wrong-key substitution is an app-layer problem → UVChat key transparency (`uvsm_kt`), pinned release roots.
- **A4**: hybrid: X-Wing (ML-KEM-768 + X25519) or, for long-lived data, MLKEM1024-P384 (ML-KEM-1024 + P-384, category 5); signatures require BOTH ML-DSA/SLH-DSA AND Ed25519 to verify. Two PQ families available (lattice ML-DSA, hash-based SLH-DSA) so roots can avoid lattice-only risk.
- **A5**: signed seal binds the signature to the envelope core (incl. random salt and, in envelope v2, the key commitment), so content cannot be re-sent under a new envelope without the signature failing; recipient-set binding is application-level (documented). Envelope v2 (default since 0.1.0-preview.4) is key-committing: a malicious sender cannot make one envelope open to different plaintexts for different recipients (attack-lab F-01); legacy v1 envelopes remain readable and do not have this property (SPEC §6).
- **A6**: one suite id per role, bound into KDF info and signatures; strict Policy allow-list; unknown suite/version/flags fail; no in-object negotiation; Argon2 cost floor in protected keys.
- **A7**: strict decoders (length caps, no trailing bytes, fixed sizes per suite), fuzzed (`ts/test/fuzz.ts`); only `UvPqError` escapes.
- **A8**: in TypeScript, all secret-dependent arithmetic is in OpenSSL 3.5 / liboqs; UV-PQ code compares secrets with `timingSafeEqual` only and never branches on secret data except AEAD success/failure (public outcome). ML-KEM implicit rejection is kept. See `ts/tools/ct-check.ts` (indicative only). Rust backend: a Valgrind taint check in CI (`rust/ct-valgrind`) covers ML-KEM decapsulation incl. implicit rejection, X25519, P-384, Ed25519, AES-GCM and HKDF; ML-DSA and SLH-DSA signing are NOT covered by that method (it cannot tell public intermediate values from secrets) — a method limit, not a found leak. Since 2026-12-09 the run also covers SHA3-256 over the combiner input and `subtle` equality, and logs AES-GCM decryption and ML-DSA-65 signing informationally (SIDE_CHANNELS.md): for decryption the method reports the branch on the tag-check result, which is the public success/failure outcome. A8 is software timing only.
- **A10**: SPEC §8 method 3 seals the key under a DEK that a non-exportable hardware key (StrongBox/TEE/Secure Enclave) wraps; the blob binds platform and alias, and every hardware failure fails closed with no software fallback. A copied blob is useless off the device. Limits: the platform byte is the app's claim, not attestation; on an unlocked, compromised device (A9) the attacker can ask the hardware to unwrap. Not yet run on a real phone.
- **A11**: tool-call statements are signed by the tool router (not by the model), bind hashes of the exact input and output, and form a hash chain (gaps, reordering and splicing are detected); media manifests bind the content hash. Reserved contexts stop a key that also signs tokens from being used to forge statements. ProVerif model `formal/provenance.pvl`. Limits: a signature proves which key signed, not that the content is true; a router whose key is stolen can sign anything.

## Residual risks / non-goals
- **Physical side channels (power, EM, acoustic) and faults (glitching, laser, Rowhammer) on the device**: out of scope for
  UV-PQ as a software library; named here because published work targets ML-DSA and SLH-DSA this way
  (an internal research note of 2026-12-09). Nothing in UV-PQ claims resistance. Mitigation, where it matters, is hardware:
  keys that never leave a secure element, which today does not offer ML-DSA (platform/README.md).
  2026 regression cases on record: first-order masked ML-DSA broken with at most 90 power traces and ML-DSA-87
  without masking with 4 (ePrint 2026/1904, CCS 2026), and hedged signing giving no protection in that setting
  (ePrint 2026/056). They need a trace-collection lab on the target hardware; no software test can reproduce
  them, so UV-PQ does not claim to "test" them. Anyone signing with ML-DSA on a device an attacker can probe
  should assume these attacks apply.
  Further 2026 work on record (Assurance Lab 2026.12.4, abstracts only): single-trace ML-KEM key recovery that
  uses the on-device known-answer test as the profiling trace (ePrint 2026/3166), improved plaintext-checking
  oracles (2026/3152), single-trace NTT attacks (2026/2865), an attack on a hardware ML-DSA accelerator
  (2026/3027) and CPA on SHA-2-based SLH-DSA (2026/2753).
  **Requirement:** any device or HSM that holds a UV signing or decapsulation key where an attacker can measure
  power or EM must use a masked, side-channel-hardened implementation evaluated for that hardware; UV-PQ's
  software build is not masked and is not that implementation.
  Self-test exposure (checked 2026-12-11): the power-on self-tests use only the fixed test keys in
  `selftest_kat.bin`, never a long-term key. The pairwise consistency test runs once on a freshly generated key.
  Verify-after-sign uses the public key. SLH-DSA signing is computed twice and compared (§5.2.1 of SPEC), which
  gives a physical attacker two traces per signature; this matters only in the physical setting above.
- **Single mathematical family against a quantum adversary**: X-Wing (`0x0001`), MLKEM1024-P384 (`0x0002`) and
  ML-KEM-1024 (`0x0003`) all rest on module lattices once the classical half is broken. A structural advance
  against module lattices (CIRG statement 1, 30 Nov 2026, expects the new quantum algorithm to improve) would
  hit all three. `0x0004` (SPEC §3.3) adds FrodoKEM (unstructured LWE) under a universal combiner for data that
  must outlive that risk; it is opt-in, Rust only, and its source is not yet compiled in CI (2026-12-09).
- **Verify-after-sign is not a fault countermeasure in general**: it catches faults that produce an invalid
  signature. A fault that still yields a VALID signature and leaks key material through it (e.g. SLH-DSA tree
  grafting) passes verify-after-sign; Rust counters that case for SLH-DSA by signing twice with the same
  randomness and comparing, the TS reference (OpenSSL) cannot.
- **Backend versions with known timing fixes on other targets**: RustCrypto ml-kem 0.3.5 / 0.3.7 fix timing on
  Cortex-M3 / RV32I. UV-PQ pins 0.3.4 and ships no such build; the upgrade is prepared (needs a lockfile refresh
  with a Rust toolchain and a full lab run). Do not build the core for those targets before it lands.
- **Not externally audited.** Required before any claim beyond "built on FIPS 203/204/205".
- JavaScript cannot reliably wipe memory (GC copies); `wipe()` is best-effort. Native backends (Rust) should use `zeroize`.
- No forward secrecy inside a single envelope (it is a one-shot KEM to a static key). Messaging FS/PCS comes from UVSM's ratchet, not from envelopes.
- A recipient can re-encrypt the DEK to others (inherent to multi-recipient encryption without recipient-bound signatures).
- Key distribution/authenticity (which public key belongs to whom) is outside UV-PQ: KT, pinning, or PKI must supply it.
- WebPKI certificates cannot be made PQ today by UV alone; the connection layer depends on browsers/CAs.
- Quantum attacks on symmetric primitives (Grover) are covered by 256-bit keys.
- Hardware wrap (A10) depends on the phone's secure hardware and its vendor; UV-PQ cannot verify that hardware from inside the app beyond what the platform reports.
