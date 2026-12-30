# UV-PQ v1 — United Valuta PQ specification

Status: **DRAFT v1 (SOURCE_READY, wire format frozen by `vectors/uvpq-v1-vectors.json`)**; envelope format v2
(key-committing, §6.1) since 0.1.0-preview.4.
Built on NIST FIPS 203 / 204 / 205. **Not yet externally audited.** No claim of
"quantum-proof" or certification is made or implied.

Editor: United Valuta. Date: 2026-12-07.

---

## 1. Scope and principles

UV-PQ is a protocol, object format, API and key-management layer. It defines
**no new cryptographic primitive**. Every primitive comes from a standard and
from a maintained upstream implementation; which ones are formally verified or
independently audited is listed per library in §10 and PROVENANCE.md.

1. **Hybrid always.** Every public-key operation combines a NIST post-quantum
   algorithm with a mature classical one (X25519 / P-384 / Ed25519). An attacker must
   break both.
2. **One suite id per role, bound everywhere.** No per-field negotiation inside
   an object. The suite id is in the header and is input to every KDF and
   signature, so a changed id breaks the object instead of weakening it.
3. **Fail closed.** Unknown version, kind, suite, flag, length or trailing byte
   is an error. A suite that the caller's **Policy** does not list is an error
   even if the library implements it.
4. **Domain separation.** Every derivation and signature carries a fixed UV-PQ
   label plus an application **context** string (e.g. `uv-auth/access-token`).
   An object made for one context never validates in another.
5. **Agility by policy, not by code paths.** Retiring a suite is a policy change
   (remove it from the allow list), followed by `rewrap` (§7) of stored data.

## 2. Notation

- `||` concatenation. All integers big-endian.
- `u8`, `u16`, `u32`, `u64` fixed-width unsigned integers.
- `bytes(x)` = `u32 len(x) || x` (max 64 MiB). `short(x)` = `u8 len(x) || x` (max 255).
- `SHA3-256`, `SHA-512`, `SHAKE256` per FIPS 202 / 180-4.
- `HKDF(ikm, salt, info, L)` = HKDF-SHA-512 (RFC 5869).
- `AEAD` = AES-256-GCM (SP 800-38D), 96-bit nonce, 128-bit tag.

## 3. Algorithm suites

| Role | Id | Name | Components | Status |
|---|---|---|---|---|
| KEM | `0x0001` | `UVPQ-KEM-XWING` | X-Wing = ML-KEM-768 (FIPS 203) + X25519, SHA3-256 combiner (draft-connolly-cfrg-xwing-kem-11) | v1 default |
| KEM | `0x0002` | `UVPQ-KEM-MLKEM1024-P384` | MLKEM1024-P384 = ML-KEM-1024 (FIPS 203, category 5) + P-384 (SP 800-186), CG framework, SHA3-256 C2PRI combiner (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3) | v1 since 0.1.0-preview.3, `LONG_LIVED` profile (pk 1665 B, ct 1665 B) |
| KEM | `0x0003` | `UVPQ-KEM-MLKEM1024` | pure ML-KEM-1024 (FIPS 203, category 5), no classical component | opt-in since 0.1.0-preview.10 (draft), CNSA 2.0 end state (§3.2); not in the default policy (pk 1568 B, ct 1568 B) |
| KEM | `0x0004` | `UVPQ-KEM-FRODO1344-MLKEM1024-P384` | FrodoKEM-1344-SHAKE (ISO/IEC 18033-2 Amd 2:2026, unstructured LWE) + `0x0002`, UK framework, SHA3-256 universal combiner (draft-irtf-cfrg-hybrid-kems-12 §5.4) | opt-in draft 2026-12-09 (§3.3), Rust crate only; not in the default policy (pk 23 185 B, ct 23 361 B) |
| SIG | `0x0101` | `UVPQ-SIG-MLDSA65-ED25519` | ML-DSA-65 (FIPS 204) + Ed25519 | v1 default |
| SIG | `0x0102` | `UVPQ-SIG-MLDSA87-ED25519` | ML-DSA-87 + Ed25519 | v1, high assurance |
| SIG | `0x0103` | `UVPQ-SIG-SLHDSA128S-ED25519` | SLH-DSA-SHA2-128s (FIPS 205, pure) + Ed25519 | v1, roots / release signing |
| SIG | `0x0104` | `UVPQ-SIG-SLHDSA256S-ED25519` | SLH-DSA-SHA2-256s (FIPS 205, pure, category 5) + Ed25519 | v1, long-lived roots of trust (pk 64+32 B, sig 29 792+64 B, slow to sign) |
| SIG | `0x0105` | `UVPQ-SIG-MLDSA87` | pure ML-DSA-87 (FIPS 204, category 5), no Ed25519 | opt-in since 0.1.0-preview.10 (draft), CNSA 2.0 end state (§3.2); not in the default policy (pk 2592 B, sig 4627 B) |
| AEAD | `0x0201` | `UVPQ-AEAD-AES256GCM-STREAM64K` | AES-256-GCM, STREAM, 64 KiB | v1 default |
| AEAD | `0x0202` | reserved | XChaCha20-Poly1305 STREAM | refused until native backends ship it |

Default Policy: KEM {`0x0001`,`0x0002`}, SIG {`0x0101`,`0x0102`,`0x0103`,`0x0104`}, AEAD {`0x0201`}.
Applications SHOULD narrow it (e.g. release verification: SIG {`0x0103`} only).

Category-5 Policy (`CAT5_POLICY` / `Policy::cat5()`, since 2026-12-08, R-07): KEM {`0x0002`; Rust also `0x0004`}, SIG {`0x0102`,`0x0104`},
AEAD {`0x0201`}. For deployments that must use the highest NIST category (ANSSI 2026 opinion, ASD ISM after 2030) and for
UV long-lived data. Weaker suites are refused with `POLICY`.

History of `0x0002`: until 0.1.0-preview.2 the id was *reserved* as "ML-KEM-1024 + X25519" and
refused by every implementation. That reservation had no standard behind it (no concrete instance,
label or test vectors exists anywhere), so it was corrected before any object could carry the id:
`0x0002` is MLKEM1024-P384 (§5.1.2). No object with the old meaning was ever accepted, so §11
("ids are never reused") is not broken.

### 3.0 Pure PQ suites (draft 2026-12-09)

`0x0003` and `0x0105` drop the classical component. They exist for deployments that must reach the CNSA 2.0
end state (NSA CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) or otherwise must not depend on a
classical algorithm. **Hybrid stays the UV default**: the default policy does not list them, so an object made
with a pure suite is refused (`POLICY`) unless the reader opts in.

- `0x0003`: secret = 32-byte seed; `(d || z) = SHAKE256(seed, 64)` (as in the hybrid suites); public key = the
  FIPS 203 encapsulation key; ciphertext and shared secret are the FIPS 203 values unchanged (the envelope KDF
  binds suite id and context, §6). Implicit rejection per FIPS 203.
- `0x0105`: secret = ML-DSA ξ (32 B), public = ML-DSA-87 pk, signature = the ML-DSA-87 signature of the same
  message representative `M'` as §5.2 with context = suite name `UVPQ-SIG-MLDSA87`. No Ed25519 part.
- **CNSA 2.0 policy** (`CNSA2_POLICY` / `Policy::cnsa2()`): KEM {`0x0003`}, SIG {`0x0105`}, AEAD {`0x0201`};
  hybrid and classical suites are refused. Profile `PURE_PQ` / `Profile::PurePq` = `0x0003` + `0x0105`.
- Key generation and sealing to a recipient accept every implemented suite (the caller chooses); decoding,
  opening and verifying always use the reader's policy. C ABI: keys via `uvpq_kem_generate_suite` /
  `uvpq_sig_generate`, verification via `uvpq_verify_cnsa2`; opening a `0x0003` envelope through the C ABI is
  not available yet.
- Trade-off: without the classical component, a break of ML-KEM or ML-DSA is not backed up by X25519/P-384/
  Ed25519 (threat A4). Choosing these algorithms is not a claim of CNSA 2.0 or FIPS 140-3 compliance of a
  product; that needs a validated module and the deployment's own assessment.

### 3.3 Diverse-mathematics KEM (draft 2026-12-09)

Every other UV-PQ KEM rests, against a quantum adversary, on module lattices alone: X-Wing's and MLKEM1024-P384's
classical halves give no protection against a quantum computer. `0x0004` adds a second post-quantum anchor from
different mathematics: FrodoKEM, whose security rests on plain (unstructured) LWE. CIRG (statement 1, 30 Nov 2026)
assessed a new quantum algorithm against some structured (Ring/Module) lattice problems, reported no improvement on
unstructured lattices, and recommends "hybrids that combine schemes based on different mathematical foundations".
BSI (1 Oct 2026) recommends preferring ML-KEM and FrodoKEM to Classic McEliece for new developments; HQC has no
FIPS draft yet (NIST PQC page, 9 Dec 2026). Sources and the checks behind these sentences: an internal research note of 2026-12-09.

Construction: the UK framework of draft-irtf-cfrg-hybrid-kems-12 §5.4, unmodified, with KEM_PQ = FrodoKEM-1344-SHAKE
(standard salted variant, ISO/IEC 18033-2:2006/Amd 2:2026) and KEM_T = UV-PQ suite `0x0002`; PRG = SHAKE256,
KDF = SHA3-256, Label = `UVPQ-FRODO1344SHAKE-MLKEM1024-P384`.

- secret = 32-byte seed; `seed_F || seed_T = SHAKE256(seed, 112 + 32)`; FrodoKEM DeriveKeyPair(seed_F) =
  Frodo.KeyGen with randomness `s || seedSE || z = seed_F` (32 + 64 + 16 bytes); `0x0002` DeriveKeyPair(seed_T).
- public key = `ek_F (21 520 B) || ek_T (1665 B)`; ciphertext = `ct_F (21 696 B, includes the salt) || ct_T (1665 B)`.
- `ss = SHA3-256(ss_F || ss_T || ct_F || ct_T || ek_F || ek_T || Label)`: the universal combiner keeps the KEM
  IND-CCA if either component is, with no C2PRI assumption. The draft's slot names are positional; here both
  slots are post-quantum and `0x0002` also carries P-384.
- Implicit rejection inside FrodoKEM and ML-KEM; an invalid P-384 element is rejected explicitly (public data).
- Policy `Policy::diverse_pq()`: KEM {`0x0004`}, SIG {`0x0102`, `0x0104`}, AEAD {`0x0201`}. Profile
  `DiversePq`: KEM `0x0004`, SIG `0x0102`, roots `0x0104` (hash-based SLH-DSA, again different mathematics).
- Conformance: the FrodoKEM component reproduces the FrodoKEM team's known-answer test 0 for FrodoKEM-1344-SHAKE
  (`vectors/frodokem1344shake-kat0.json`); the implementation is RustCrypto `frodo-kem` 0.1.0, which reports all
  1 200 official KATs and liboqs interoperability and has no independent audit. This exact instantiation is UV-PQ's
  own: no third-party vectors exist for it.
- Cost: keys and ciphertexts are about 23 KB, and every decapsulation re-derives the FrodoKEM key pair from the seed
  (matrix generation). Meant for long-lived data, archives and backups, not for interactive traffic.
- Not available in the TypeScript reference (`SUITE`: OpenSSL 3.5 has no FrodoKEM and UV-PQ has not selected a
  JavaScript implementation) and not through the C ABI open call (default policy), like `0x0003`.
- FrodoKEM is not a CNSA 2.0 algorithm and not a NIST standard; `CNSA2_POLICY` refuses `0x0004`.

### 3.1 Profiles

A profile names a whole choice of suites for a purpose, so callers choose *what a key is for*
instead of algorithms. Profiles are an API convenience: they add no wire format and are not
negotiated. Existing defaults are unchanged (`generateKemKey()` / `generate_kem_key()` stay
X-Wing; signature generation always takes an explicit suite), so no existing caller changes
suite silently.

| Profile | KEM | SIG | Roots of trust | Use for |
|---|---|---|---|---|
| `LONG_LIVED` | `0x0002` MLKEM1024-P384 | `0x0102` ML-DSA-87 + Ed25519 | `0x0104` SLH-DSA-SHA2-256s + Ed25519 (option) | data at rest, backups, mail store, cloud objects, rotation statements, identity/authority keys |
| `DIVERSE_PQ` (Rust `Profile::DiversePq`) | `0x0004` FrodoKEM-1344 + ML-KEM-1024 + P-384 | `0x0102` ML-DSA-87 + Ed25519 | `0x0104` SLH-DSA-SHA2-256s + Ed25519 | data that must stay confidential even if module lattices fall; Rust only (§3.3) |
| `PURE_PQ` | `0x0003` ML-KEM-1024 | `0x0105` ML-DSA-87 | `0x0105` | deployments that must drop the classical component (CNSA 2.0 end state); read with the CNSA 2.0 policy |
| `INTERACTIVE` | `0x0001` X-Wing | `0x0101` ML-DSA-65 + Ed25519 | (use `LONG_LIVED`) | sessions, chat messages, tokens, short-lived and size-sensitive data |

Data that must stay confidential for a long time is the part exposed to harvest-now-decrypt-later,
so it gets the category-5 KEM; moving existing objects is a `rewrap` (§7.1) and leaves the payload
untouched. API: TS `Profile`, `profileSuites()`, `generateKemKeyForProfile()`,
`generateSigKeyForProfile(profile, { root })`; Rust `Profile`, `generate_kem_key_for()`,
`generate_sig_key_for(profile, root)`; C ABI `uvpq_kem_generate_suite(suite, ...)`.

Why these choices:
- **X-Wing** is a published, analysed hybrid KEM with a fixed combiner and test
  vectors; UV-PQ uses it unchanged (one documented addition: §5.1 low-order check).
  Standing (checked 2026-12-07): X-Wing is an individual draft (draft-connolly-cfrg-xwing-kem-11,
  Independent Submission stream), **not** a CFRG-adopted document; CFRG's own work is
  draft-irtf-cfrg-hybrid-kems / concrete-hybrid-kems. If those converge on a different
  combiner, UV-PQ adds it as a new KEM suite id and moves stored data with `rewrap` (§7.1).
- The signature construction has the same shape as RFC 10073 (LAMPS composite ML-DSA,
  Nov 2026) but uses a UV prefix and is **not** wire-compatible with X.509 composite
  signatures; a later suite may adopt RFC 10073 encodings for certificate use.
- TLS (§9) uses RFC 10024 X25519MLKEM768 (codepoint 0x11EC).
- **ML-DSA-65** gives category 3 at practical sizes (sig 3309 B). **SLH-DSA**
  rests only on hash assumptions, a deliberate second family for long-lived roots.
- **Ed25519/X25519** keep today's security if a lattice scheme is broken.

## 4. Object header and key objects

Every UV-PQ object starts with an 8-byte header:

```
"UVPQ" (4) | u8 version = 1 | u8 kind | u16 suite
```

| kind | Object |
|---|---|
| `0x01` | KEM public key — body `bytes(pk)` (X-Wing: 1216 B = ML-KEM-768 ek 1184 ‖ X25519 32; MLKEM1024-P384: 1665 B = ML-KEM-1024 ek 1568 ‖ P-384 SEC1 uncompressed point 97) |
| `0x02` | KEM secret key — body `bytes(sk)` (X-Wing and MLKEM1024-P384: 32-byte seed) |
| `0x03` | SIG public key — body `bytes(pqPk || ed25519Pk)` |
| `0x04` | SIG secret key — body `bytes(pqSecret || ed25519Seed)`; ML-DSA: 32-byte ξ, SLH-DSA: 64-byte sk |
| `0x10` | Envelope (§6 version 1, §6.1 version 2) |
| `0x20` | Detached signature (§5.2) |
| `0x30` | Rotation statement (§7.2) |
| `0x31` | Sequenced rotation statement (§7.2a) |
| `0x40` | Protected secret key (§8) |

**Key id** (16 bytes):
`kid = SHA3-256("UVPQ-v1-KID\0" || u8 kind || u16 suite || pk)[0..16]`
with `kind` = the public-key kind.

Secret keys are stored as **seeds** where the standard defines one (X-Wing,
ML-DSA ξ, Ed25519): small, and re-derivation re-checks consistency. The SLH-DSA
secret embeds PK.root. Both implementations recompute PK.root from SK.seed and PK.seed on import
(FIPS 205 Alg. 18) and refuse a mismatch with `KEY` (attack-lab F-10): Rust via `slh_keygen_internal`,
TS via the FIPS 205 SHA2 key-generation path on node:crypto SHA-256/SHA-512 (OpenSSL 3.5 imports
SLH-DSA keys without this check and Node exposes no seeded keygen).

## 5. Primitives as used

### 5.1 Hybrid KEMs

#### 5.1.1 `0x0001` X-Wing
Exactly as draft-connolly-cfrg-xwing-kem-11 §5:
`expand(sk) = SHAKE256(sk, 96)`; ML-KEM-768 `KeyGen_internal(d=e[0:32], z=e[32:64])`;
X25519 secret `e[64:96]`; `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`;
`ct = ct_M (1088) || ct_X (32)`.
UV addition: an all-zero X25519 output (low-order point) is rejected (RFC 7748 §6.1).
This only changes behaviour for malicious inputs.
**Interop difference (recorded 2026-12-16).** The draft itself does not reject a low-order X25519 output; it
derives a key from it. An implementation that follows the draft to the letter therefore accepts a ciphertext
that UV-PQ refuses. Honest peers never produce one, so interop between honest parties is unaffected; test
suites that feed low-order points will see `KEM` from UV-PQ where the draft returns a key.

#### 5.1.2 `0x0002` MLKEM1024-P384
Exactly as **draft-irtf-cfrg-concrete-hybrid-kems-04** §4.3 (Connolly & Barnes, 6 July 2026), i.e. the
**CG framework** of **draft-irtf-cfrg-hybrid-kems-12** §5.5 with Group_T = P-384, KEM_PQ = ML-KEM-1024,
PRG = SHAKE256, KDF = SHA3-256, Label = `"MLKEM1024-P384"` (`4d4c4b454d313032342d50333834`):

- `e = SHAKE256(sk, 112)`; ML-KEM-1024 `KeyGen_internal(d = e[0:32], z = e[32:64])`;
  P-384 scalar `k = RandomScalar(e[64:112])` = OS2IP of the 48 bytes, rejected if `0` or `>= n`
  (with Nseed = Nscalar = 48 there is no second candidate: rejection is an error, probability < 2^-192).
- `pk = ek_PQ (1568) || ek_T (97)`, `ek_T = k·G` as a SEC1 uncompressed point.
- Encaps: `(ss_PQ, ct_PQ) = ML-KEM-1024.Encaps(ek_PQ)`; ephemeral `k_E = RandomScalar(random(48))`;
  `ct_T = k_E·G`; `ss_T` = X coordinate (48 B) of `k_E·ek_T`.
- `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`; `ct = ct_PQ (1568) || ct_T (97)`.
- Decaps recomputes from the seed; the ML-KEM part rejects implicitly (FIPS 203). A P-384 element
  that is not an uncompressed SEC1 point on the curve is rejected explicitly (`KEM` error); this
  depends only on public data (hybrid-kems-12 §4.2).
- Deterministic encapsulation for test vectors: randomness = `m (32) || P-384 seed (48)` (80 B).

The draft is an Internet-Draft, **not an RFC**: the construction, label or vectors can still change
before publication. UV-PQ pins revision **-04** and its Appendix B.3 vectors
(`vectors/mlkem1024-p384-draft04-vectors.json`, all 10 must pass). If the published RFC differs in
any byte, it gets a **new** KEM suite id and stored data moves with `rewrap` (§7.1); `0x0002` keeps
the -04 meaning. The same object is registered as HPKE KEM `0x0051` in draft-ietf-hpke-pq-05 and uses
the curve/level pairing of TLS SecP384r1MLKEM1024 (RFC 10024); UV-PQ does not claim interoperability
with either until it has been cross-checked.

#### 5.1.3 Implementation checks for the KEM combiners (2026-12-11)
UV-PQ's own checklist, not taken from any paper. ePrint 2026/3182 ("Combining Securely Is Hard") names ten risk
types for hybrid-KEM implementations; on 2026-12-11 only its abstract was known here (the full text could not be
retrieved), so a check against those ten types is **open**.

| Check | 0x0001 X-Wing | 0x0002 MLKEM1024-P384 | 0x0003 ML-KEM-1024 | 0x0004 FRODO1344-MLKEM1024-P384 |
|---|---|---|---|---|
| Combiner hashes both shared secrets | yes | yes | n/a (one KEM) | yes (ss_F, ss_T) |
| Ciphertext bound | classical ct only; ML-KEM ct covered by ML-KEM's C2PRI property (X-Wing draft) | classical ct only, same argument (CG framework) | n/a | both cts (universal combiner) |
| Public key bound | classical pk only (same argument) | classical pk only | n/a | both public keys |
| Domain separation | fixed X-Wing label | label `MLKEM1024-P384` | suite id in the envelope | ISO label; envelope binds suite id and context (§6) |
| Fixed-length inputs (no length ambiguity) | yes, all fields fixed size | yes | n/a | yes |
| Invalid classical element | low-order X25519 output rejected (UV addition) | non-uncompressed / off-curve P-384 point rejected explicitly; depends only on public data | n/a | same as 0x0002 |
| Invalid PQ ciphertext | implicit rejection (FIPS 203) | implicit rejection | implicit rejection | implicit rejection in FrodoKEM and ML-KEM |
| Wrong ciphertext length | explicit error (public) | explicit error | explicit error | explicit error |
| One key per suite | envelope open refuses a stanza whose suite differs from the key object's suite (§4 header); the raw `kem_suite` API takes the suite from the caller, who must not reuse one seed under two suites | same | same | same |
| Seed expansion domain-separated per suite | yes (SHAKE256 output split, per draft) | yes | yes | yes (SPEC §3.3) |
| Tested | draft-11 vector, ACVP/Wycheproof ML-KEM, Wycheproof X25519, ProVerif | draft-04 vectors (10), ProVerif | ACVP/Wycheproof, ProVerif (new, not run yet) | KAT 0 + full FrodoKEM KAT (CI, not run yet), ProVerif (new, not run yet), fuzz `kem_frodo` |

### 5.2 Hybrid signatures
Message representative (same shape as draft-ietf-lamps-pq-composite-sigs, UV prefix):

```
M' = "UVPQ-v1-SIG\0" || u16 suite || short(ctx) || SHA-512(M)
pqSig = ML-DSA.Sign / SLH-DSA.Sign(sk_pq, M', context = ASCII suite name)   (FIPS 204/205 pure, hedged)
edSig = Ed25519.Sign(sk_ed, M')
signature = pqSig || edSig        (fixed lengths per suite)
```

Valid **iff both** components verify. Detached signature object (kind `0x20`):
`header(0x20, suite) | kid (16) | short(ctx) | bytes(signature)`.
Verifiers state the context they expect; a mismatch is "invalid".
Contexts are UTF-8 and compared as bytes; an ill-formed string (lone surrogate) or
invalid stored UTF-8 is an error, never replaced. The contexts `uvpq-rotation`,
`uvpq-seal/*` and `uvpq-provenance/*` are reserved: the public sign/verify API refuses them, so an application
that signs caller-chosen (context, message) pairs cannot mint rotation statements,
envelope signatures or provenance statements.

### 5.2.1 Verify-after-sign (fault countermeasure)

A signer MUST verify the complete hybrid signature against the signing key's stored public
key before releasing it, and MUST return an error (code `BACKEND`) instead of the signature
when that check fails. This turns a fault during signing (glitch, Rowhammer, corrupted
secret key in memory) into a refusal instead of a faulty signature: faulty outputs are what
differential fault attacks on deterministic Ed25519 and loop-abort / nonce faults on ML-DSA
exploit. Added 2026-12-08 (research round R-01); costs one verification per signature.

SLH-DSA needs more: a fault in an inner WOTS+/XMSS layer yields a signature that still
verifies but lets an attacker graft subtrees (universal forgery from one faulty signature,
Castelnovi–Martinelli–Prest 2018). Implementations that control the FIPS 205 `opt_rand`
input SHOULD therefore sign twice with the same `opt_rand` and release the signature only if
both runs are byte-identical (R-05; Rust core since 2026-12-08, doubling SLH-DSA signing
time). The TypeScript reference signs through OpenSSL via `node:crypto`, which does not
expose `opt_rand`; it relies on verify-after-sign and on SLH-DSA being used only for rare,
offline root and release signatures (§11 ceremony).

### 5.2.2 Verifying many signatures (draft 2026-12-09, API only)

`verify_many(context, message, [(public, signature)...])` checks one (context, message)
against many signers and returns one boolean per item, in order. It is exactly `verify` per
item: no new format, no aggregation, no shortcut. A malformed public key or signature, or a
signature by another key, yields `false` for that item; the call fails only for a reserved
context or, in the C ABI, unequal list lengths or bad framing. Implementations MAY verify
items in parallel. Distinct-signer and threshold (quorum) rules belong to the caller.
C ABI: `uvpq_verify_many` takes framed lists (u32 big-endian length || object) and returns
one byte per item (1 valid, 0 not valid).

### 5.3 IETF composite export (RFC 10073)

For parties that speak the IETF composite format (X.509, CMS, PKI), the TypeScript reference
offers `compositeSign` / `compositeVerify` for `id-MLDSA65-Ed25519-SHA512`
(OID 1.3.6.1.5.5.7.6.48), exactly as RFC 10073 §2.2–§4:
`M' = "CompositeAlgorithmSignatures2025" || Label || u8 len(ctx) || ctx || SHA-512(M)`, ML-DSA-65
signs M' with context = Label, Ed25519 signs M', signature = mldsaSig || edSig (3373 B), public key
= mldsaPK || edPK (1984 B), private key = ML-DSA seed || Ed25519 seed (64 B). Verify-after-sign
(§5.2.1) applies. This is an export format next to the UV-PQ wire format, not a replacement:
UV-PQ objects keep §5.2. The key byte layouts equal suite `0x0101`, and the two formats never
accept each other's signatures (different prefix and ML-DSA context), but a key SHOULD be generated
for one format only. RFC 10073 defines no ML-DSA-87 + Ed25519 composite; UV-PQ `0x0102` therefore
has no RFC 10073 equivalent. Status: self-tested; check against the RFC's published test vectors
is pending (R-06).

## 6. Envelope (messages, files, mail, cloud objects, backups)

```
core    = header(0x10, aeadSuite) | u8 flags | u8 chunkLog2 (=16) | short(context, max 245 B) | salt (32)
stanzas = u16 n (1..1024) | n × ( u16 kemSuite | kid (16) | bytes(kemCt) | bytes(wrappedDek) )
payload = chunk records: bytes(AEAD ciphertext)
```

- `coreHash = SHA3-256(core)`. `flags` bit 0 = signed; other bits MUST be 0.
- `DEK` = 32 random bytes per envelope.
- Per recipient: `(ss, kemCt) = KEM.Encaps(pk)`;
  `aad_r = coreHash || u16 kemSuite || kid`;
  `kek = HKDF(ss, coreHash, "UVPQ-v1-WRAP\0" || u16 kemSuite || kid, 32)`;
  `wrappedDek = AEAD(kek, nonce = 0^12, aad_r, DEK)` (kek is single-use).
- `payloadKey = HKDF(DEK, coreHash, "UVPQ-v1-PAYLOAD\0", 32)`.
- Payload: plaintext split in 64 KiB chunks (an empty plaintext is one empty
  chunk). Chunk `i` nonce = `u88 i || u8 last` (STREAM, Hoang–Reyhanitabar–Rogaway–Vizár);
  AAD empty. Exactly one final chunk, it must be the last record; every non-final
  chunk is exactly 64 KiB. Truncation, reordering, and appending all fail.
- **Signed** envelopes (sign-then-encrypt): the encrypted body is
  `bytes(sigObject) || plaintext`, where `sigObject` signs
  `coreHash || plaintext` under context `"uvpq-seal/" || context`. The sender
  identity is therefore hidden from anyone who is not a recipient.
- Opening: caller supplies expected context (mismatch = error), its keys, and
  (for signed envelopes) the known signer keys. Unknown signer = error. Supplying
  signer keys means a signature is required unless the caller explicitly opts out.
- Recovering the DEK: every stanza for one of the caller's keys is tried; a stanza
  that fails to decapsulate or unwrap is skipped, and a DEK is accepted only if it
  authenticates the first payload record. `rewrap` uses the same rule, so an
  injected stanza can neither block opening nor make a migration wrap a wrong key.

Properties: any change to the core breaks every stanza and the payload.
Stanzas are bound to the core but not to each other; this is what makes
`rewrap` possible. Recipient-set integrity requires a signature that covers
it (applications put recipients in the signed content when they need that).

**Not key-committing (v1).** AES-256-GCM does not commit to its key. A *malicious
sender* can build one envelope that opens for two recipients to different plaintexts
(different DEKs in their stanzas). Recipients of a **v1** envelope must therefore not assume
they saw the same content unless it is signed. Envelope v2 (§6.1, the default since
0.1.0-preview.4) adds a key commitment that every recipient and `rewrap` check (attack-lab F-01).
A signed envelope can be rewrapped by a recipient to a third party, who then sees it as
signed by the original sender (surreptitious forwarding); bind recipients in the content
if that matters.

**Opening v1 is opt-in (since 0.1.0-preview.10).** `open` refuses a v1 envelope with `VERSION` unless the caller
sets `allow_v1` / `allowV1`: the sender chooses the version, so accepting v1 by default would let a sender choose
the format without key commitment. Use the opt-in only to read archived v1 data and re-seal it as v2. The C ABI
takes the opt-in as the flag `UVPQ_OPEN_ALLOW_V1` (4) OR-ed into `require_signature`; every language binding
exposes it as `allow_v1` / `allowV1` / `OpenAllowV1`, default off.

**Unsigned envelopes.** With an empty signer list and `require_signature` false, `open` accepts an
**unsigned** envelope: it proves only that someone who knew a recipient public key sealed it, not who. Callers
that expect a particular sender must pass that sender in `signers` (which then requires a signature) or set
`require_signature`.

### 6.1 Envelope v2 — key-committing (default)

v2 is the same object kind (`0x10`) with header **version byte = 2**. Version 2 is defined
only for kind `0x10`; every other object kind stays version 1. Everything in §6 applies,
with these differences:

```
core_v2 = "UVPQ" | u8 2 | u8 0x10 | u16 aeadSuite | u8 flags | u8 chunkLog2 (=16) | short(context, max 245 B) | salt (32) | commitment (32)
```

- `preHash = SHA3-256(core_v2 without its last 32 bytes)` (i.e. up to and including `salt`).
- `commitment = HKDF(DEK, preHash, "UVPQ-v2-COMMIT\0", 32)`.
- `coreHash = SHA3-256(core_v2)` — it covers the commitment, so the commitment is bound into
  every stanza (`aad_r` and the `kek` salt), into the payload key and, for signed envelopes,
  into the sender signature (`coreHash || plaintext`).
- Labels: `kek = HKDF(ss, coreHash, "UVPQ-v2-WRAP\0" || u16 kemSuite || kid, 32)`,
  `payloadKey = HKDF(DEK, coreHash, "UVPQ-v2-PAYLOAD\0", 32)`. Stanzas, payload and STREAM
  are otherwise byte-for-byte as in v1.
- Recovering the DEK: as in §6 (every matching stanza is tried, failures are skipped), but a
  candidate DEK is accepted only if `HKDF(DEK, preHash, "UVPQ-v2-COMMIT\0", 32)` equals the stored
  commitment (constant-time comparison) **and** it authenticates the first payload record. The
  commitment is checked before any payload byte is decrypted. `rewrap` applies the same rule.
- Errors are unchanged: `NO_KEY` if no stanza for the caller's keys unwraps; `AUTH` if at least one
  unwraps but no candidate matches the commitment and authenticates the payload.
- Size: **+32 bytes per envelope**, independent of the number of recipients. Cost: one extra HKDF
  per seal and per candidate DEK on open.

**Property.** All bytes of an envelope, including the commitment, are fixed for every recipient.
Two recipients can only accept different DEKs if both reproduce the same commitment for the same
`preHash`, i.e. find a collision of HKDF-SHA-512 (HMAC-SHA-512) truncated to 256 bits (≈2^128 work).
With one DEK there is one payload key, the chunk nonces are fixed by position and the AAD is empty,
so AES-GCM decryption gives every recipient the same plaintext or fails. Therefore every recipient of
one v2 envelope obtains **the same plaintext or an error**. The commitment is a PRF output of the DEK
under a separate label and salt, so it does not reveal the DEK or the payload key.

**Why this construction.** It is the generic "commit to the key alongside the ciphertext, derived by a
collision-resistant KDF, check before decrypting" fix, the simplest analysed option that keeps
AES-256-GCM and the v1 STREAM layout unchanged:
- Grubbs, Lu, Ristenpart, *Message Franking via Committing Authenticated Encryption*, CRYPTO 2017, and
  Dodis, Grubbs, Ristenpart, Woodage, *Fast Message Franking: From Invisible Salamanders to
  Encryptment*, CRYPTO 2018 — the multi-recipient attack class F-01 belongs to (AES-GCM is not committing).
- Albertini, Duong, Gueron, Kölbl, Luykx, Schmieg, *How to Abuse and Fix Authenticated Encryption Without
  Key Commitment*, USENIX Security 2022 — attacks on GCM-based envelope formats and the fix of storing a
  key commitment derived from the key and checking it before decryption.
- Bellare, Hoang, *Efficient Schemes for Committing Authenticated Encryption*, EUROCRYPT 2022 — commitment
  notions (CMT-1 … CMT-4) and generic transforms (e.g. CTX). UV-PQ v2 gives key commitment; because the
  nonce and AAD are fixed by the envelope bytes, this suffices for "same plaintext or fail".
- Len, Grubbs, Ristenpart, *Partitioning Oracle Attacks*, USENIX Security 2021 — why non-committing AEAD
  also matters for password/key-guessing oracles.
- The AWS Encryption SDK message format version 2 ships the same pattern (a commitment derived from the
  data key with HKDF-SHA-512, stored in the header and checked before decryption).

A committing AEAD (e.g. CTX applied to GCM) was not chosen: it would change the payload format and
needs a new AEAD suite, while the core commitment is one KDF call and one field.

**Compatibility.** Readers accept versions 1 and 2 of kind `0x10`; any other version is `VERSION`.
Writers produce v2. Writing v1 is **deprecated** and kept only for peers that cannot read v2 yet
(TS `seal(..., { version: 1 })`, Rust `seal_v1`); the C ABI, WASM, Dart and JVM bindings write v2 only.
`rewrap` keeps the version of the envelope it is given (a v1 envelope stays v1; moving stored v1 data
to v2 is open + seal, because the v2 core and payload key differ). The F-01 attack is pinned by
`vectors/uvpq-keycommit-vectors.json`: the v1 case opens to two different plaintexts (documented legacy
behaviour), the v2 cases open for the committed recipient and fail with `AUTH` for the other.

### 6.2 Streaming seal and open (no format change)

The §6 payload is already a sequence of independently authenticated records with a final-record
flag in the nonce, so an envelope can be written and read in one pass with bounded memory. Streaming
adds **no new bytes, labels or version**: a streamed envelope is byte-for-byte the v2 envelope that
the in-memory `seal` writes for the same plaintext and the same randomness, and either opener reads
either output. (Both implementations build the in-memory and the streamed envelope from the same
prepared core/stanzas and the same payload writer; tests compare the bytes.)

- **Writer.** After the core and stanzas, plaintext is cut into 64 KiB chunks. A full chunk is
  written only once the writer knows whether more plaintext follows (one chunk of lookahead), so a
  plaintext of exactly `k × 64 KiB` has `k` records (the last one full and final) and an empty
  plaintext has one empty final record, exactly as in §6. Memory: two chunks.
- **Reader.** Reads the core and stanza section (each stanza field length-capped before it is read),
  then applies every §6/§6.1 check of the in-memory open: context, signature requirement, stanza
  trial with key commitment and first-record authentication. A record is final iff no byte follows
  it, so the nonce of every record is fixed by its position and by the end of the input:
  - dropping trailing records → the new last record fails with the `last = 1` nonce (`AUTH`);
  - reordering → wrong counter in the nonce (`AUTH`);
  - appending anything after the final record → the final record fails with `last = 0` (`AUTH`);
  - cutting inside a record → `DECODE`.
  Error codes equal those of the in-memory open for the same bytes (tested).
- **Release of plaintext.** The reader outputs each chunk after it authenticates and before the end
  of the input is known. A truncated envelope therefore yields an authentic **prefix** and then an
  error; callers MUST NOT use the output unless the open completed without error. The file helpers
  (TS `sealFile` / `openFile`, the Rust example `stream`) write to a temporary file and rename it to
  the requested name only on success.
- **Scope.** Streaming writes and reads **v2, unsigned** envelopes only. A signed envelope's signature
  precedes the plaintext and covers all of it (§6), so it cannot be produced in one pass or verified
  before plaintext is released; the streaming reader refuses it (`DECODE`) and the streaming writer
  refuses a signer (`ENCODE`). v1 is refused by the streaming reader (`VERSION`); open it in memory.
  Applications that need sender authenticity for a streamed archive sign a manifest (e.g. the
  archive's SHA-512) separately.
- **APIs.** TS: `sealStream(source, { context, recipients })` and `openStream(source, openOptions)`
  (async generators over any byte iterable), `sealFile` / `openFile`. Rust: `seal_stream(Read, Write, &SealOptions)`
  and `open_stream(Read, Write, &OpenOptions)`. I/O errors in Rust map to `DECODE` ("read failed") and
  `ENCODE` ("write failed").

## 7. Key rotation

### 7.1 Rewrap
`rewrap(env, using, add, remove)` recovers the DEK and rebuilds only the
stanzas. Payload bytes are unchanged; this is how stored data, mailboxes and
backups move to new keys or (later) a new KEM suite without re-encryption.

### 7.2 Rotation statement (kind `0x30`)
```
tbs  = bytes(oldPublicKeyObject) | bytes(newPublicKeyObject) | u64 issuedAtMs | u64 oldKeyNotAfterMs | u8 reason
body = tbs | bytes(authoritySig) | bytes(proofOfPossession)
```
`authoritySig` = detached signature by the identity/authority key under context
`uvpq-rotation`. If the new key is a signing key, `proofOfPossession` is its own
signature over `tbs`; otherwise empty. Reasons: 1 scheduled, 2 compromise, 3 suite migration.
Verifiers refuse any other reason, `oldKeyNotAfterMs < issuedAtMs`, and a header suite
that differs from the authority signature's suite. A statement carries no sequence number:
applications that may issue several statements for one key keep their own ordering, or use §7.2a.

### 7.2a Sequenced rotation statement (kind `0x31`, Lab R4-1)
```
tbs  = bytes(oldPublicKeyObject) | bytes(newPublicKeyObject) | u64 sequence | u64 issuedAtMs | u64 oldKeyNotAfterMs | u8 reason
body = tbs | bytes(authoritySig) | bytes(proofOfPossession)
```
As §7.2, signed under the reserved context `uvpq-rotation/seq`; `sequence` starts at 1 and is chosen by the
authority per key line. A relying party keeps one state per key line: the authority kid, the current key, the last
accepted sequence and statement, and every retired key. It accepts a statement only if it is signed by that
authority (all §7.2 checks first), its sequence is greater than the stored one, it starts from the current key, and
its new key is neither current nor retired. The stored statement itself is accepted again without change. A
different, validly signed statement with the stored sequence is equivocation: evidence that the authority key signed
two histories; keep both and alert. Ordering never uses `issuedAtMs`. A kind-`0x30` statement is refused on this path for every state (downgrade
replay); a standalone §7.2 check reports that it carries no anti-rollback guarantee and never updates the state. Gaps in the sequence are allowed (the chain
check already refuses a statement that does not start from the current key). Cross-implementation vectors:
`vectors/uvpq-rotation-seq-vectors.json`.

### 7.3 Key states
`active` (one per kind) → `decrypt-only` (after rotation, until every object is
rewrapped) → `retired`. A key is never retired while active.

### 7.4 Provenance statements (draft 2026-12-09)
```
signed    = bytes(statement) | bytes(signature object, context below)
tool call = "UVPQPROV" | 1 | 1 | short(agent) | short(session) | u64 seq | short(tool) | SHA-512(input) | SHA-512(output) | u64 timeMs | prev (64)
            context "uvpq-provenance/tool-call"; prev = SHA-512(previous signed statement of the session), 64 zero bytes for seq 0
media     = "UVPQPROV" | 1 | 2 | short(mediaType) | u64 size | SHA-512(content) | short(publisher) | u64 issuedMs | bytes(assertions ≤ 64 KiB)
            context "uvpq-provenance/media"
checkpoint = "UVPQPROV" | 1 | 3 | short(log) | u64 seq | u64 size | short(head, 16..64 B) | u64 timeMs | prev (64)
            context "uvpq-provenance/log-checkpoint"                                   (draft 2026-12-10, TypeScript only)
intent    = "UVPQPROV" | 1 | 4 | short(account) | short(wallet) | short(chain) | short(operation) | short(from) | short(to)
            | short(asset) | short(amount) | short(nonce, 16..64 B) | u64 notBeforeMs | u64 expiresMs | short(policy)
            | SHA-512(payload)  context "uv-wallet/intent"                              (draft 2026-12-10, TypeScript only)
session head = "UVPQPROV" | 1 | 5 | short(agent) | short(session) | u64 count | last (64) | u64 timeMs | u8 closed (0/1)
            context "uvpq-provenance/session-head" (Lab R2-1); last = SHA-512(last signed statement), 64 zero bytes if count 0
```
Text fields are non-empty UTF-8. A session log verifies only if every signature verifies, `seq` runs 0, 1, 2, …
without gaps, every `prev` matches, and agent and session are the same throughout. The prev chain detects a dropped, inserted or reordered entry inside a log, not a log cut off at the end: checked
against a signed session head (exactly `count` entries ending in `last`, same agent and session) it does. A relying
party keeps the newest head it has seen (the ordered check refuses a lower count, a different head with the same
count, another session, and any other head after a closed one), or requires a closed one. A statement proves who
signed which bytes; it does not prove the content is true.

**Log checkpoints** sign the head of an append-only log (the last MAC of an HMAC chain, a hash chain or a Merkle
root). A checkpoint chain verifies only if signatures, `seq`, `prev` and the log name hold, size and time never
decrease, and an equal size never comes with a different head (fork). Whoever holds the log's MAC key recomputes
`head` from the stored entries; a third party with only the public key can check the checkpoints and, with a copy
held elsewhere (witness), detect a rewritten history. Without the MAC key a third party cannot check the entries.

**Wallet intents** authorise a UV-internal wallet instruction (UV wallet security rules: account, wallet, chain, nonce, expiry,
destination, amount, asset, payload, policy). `amount` is a decimal base-unit integer (no sign, no leading zeros,
≤ 78 digits); the validity window is > 0 and ≤ 15 minutes; the verifier checks account, wallet and chain against
its own record, `payloadHash` against the exact payload it acts on, the window, and single use of `nonce` (it
records the nonce in the same transaction as the action). An intent does not sign on-chain: the settlement
chain's own signature is unchanged.

## 8. Secret keys at rest (kind `0x40`)
```
header(0x40, 0x0201) | u8 method | method params | short(label) | nonce (12) | bytes(AEAD(key, nonce, aad = all previous bytes, secretKeyObject))
method 1 (KEK from KMS/HSM/OS keystore): salt (32);  key = HKDF(kek, salt, "UVPQ-v1-PROTECT\0", 32)
method 2 (passphrase): u32 memoryKiB | u32 passes | u32 parallelism | salt (16);  key = Argon2id(pass, salt, 32)
method 3 (hardware, draft 2026-12-09): u8 platform | short(alias) | bytes(wrappedDEK);  key = HKDF(DEK, "", "UVPQ-v1-PROTECT-HW\0", 32)
         wrappedDEK = HW-Wrap(DEK, aad = "UVPQ-v1-HWWRAP\0" || all bytes before wrappedDEK)   (platform 1 StrongBox, 2 TEE, 3 Secure Enclave)
```
Argon2id parameters must lie in 19 MiB..1 GiB memory, 2..10 passes, 1..8 lanes, on
protect and on open. The lower bound stops a weak blob being written; the parameters are
also covered by the AEAD tag. The upper bound limits the work a crafted blob can force
before its tag is checked. The KEK must be 32 bytes. Method 3: the DEK is 32 random bytes wrapped by a non-exportable hardware key named by
`alias`; the wrap must authenticate the aad. Opening fails closed: a refused or failed hardware unwrap, another
platform byte or alias, or a protector of another method is an error, never a fallback. Protect unwraps once
before returning (self-check). The platform byte is a claim; proving the key is hardware-backed is the
platform's key attestation (see `platform/README.md`).

## 9. Transport (TLS) profile
UV-PQ does not replace TLS. For connections the profile is:
TLS 1.3 with `X25519MLKEM768` (IANA group 0x11EC) preferred, `X25519` fallback
only where a client cannot do the hybrid; certificate chains on ECDSA P-384 or RSA
until PQ/composite WebPKI certificates are deployable. This section defines the profile only; the rollout status of individual UV services is not part of this specification.

Refinement (2026-12-09, `TLS_INTEGRATION.md`, `ts/src/tls.ts`): mode `prefer` offers `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`, then `X25519`, `secp384r1`; mode `require` offers the three hybrid groups only (links controlled on both ends). Optional channel binding: a UV-PQ signature (context `uvpq-tls/channel-binding/v1`) over role byte (1 = client, 2 = server) || the 32-byte TLS 1.3 exporter with label `EXPORTER-uvpq-channel-binding-v1` and an empty context (RFC 8446 §7.5).

## 10. Implementations and provenance
| Implementation | Primitives from | Status |
|---|---|---|
| `ts/` (Node ≥ 24.7) | OpenSSL 3.5.x via `node:crypto` (measured: 3.5.7) | reference, tests green |
| Cross-check | liboqs 0.16.0, commit `5a1a854b…` (as built for UVChat; DLL sha256 `acf9cc37…6af3`) | agrees both directions |
| Rust core (`rust/uvpq`) | RustCrypto `ml-kem` 0.3.4, `ml-dsa` 0.1.2, `slh-dsa` 0.2.0, `x25519-dalek`/`ed25519-dalek` 3.0.0, `p384` 0.14.0, `aes-gcm` 0.11.1 (exact pins in `rust/uvpq/Cargo.toml`) | implemented; tests, vectors, fuzz and timing check green in CI on Linux x86-64/ARM, macOS and Windows; verdicts agree with TS |
| Differential check | AWS-LC (`aws-lc-rs` 1.19: mlkem-native, mldsa-native) vs the Rust core (`rust/difftest-awslc`) | ML-KEM-768/1024 and ML-DSA-65/87 agree in CI; AWS-LC is a test oracle, not yet a backend |
| C ABI, WASM, Dart, Kotlin/Java | Rust core via `uvpq-ffi` (C ABI, JNI feature, WebAssembly build) | implemented; binding tests green in CI |

Every implementation MUST pass `vectors/xwing-draft11-vector1.json`,
`vectors/mlkem1024-p384-draft04-vectors.json`, `vectors/liboqs-0.16.0-crosscheck.json` and
`vectors/uvpq-v1-vectors.json` (v1 and `v2-*` envelopes) and `vectors/uvpq-keycommit-vectors.json`. (TS checks the MLKEM1024-P384 vectors by key generation, the P-384
half of the ciphertext and decapsulation, because OpenSSL's ML-KEM has no derandomized Encaps; the
Rust core also checks deterministic encapsulation byte for byte.)

## 11. Versioning
A change to any byte layout, label, or derivation is a new `version` (header
byte 5), per object kind. v1 objects stay readable as long as Policy allows their suites.
So far only the envelope (kind `0x10`) has a version 2 (§6.1).
New suites get new ids; ids are never reused.
