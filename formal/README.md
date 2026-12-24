# Formal model: envelope v2 (R-09, 2026-12-08)

A symbolic (Dolev-Yao) ProVerif model of the UV-PQ envelope (SPEC.md §6) with a hybrid KEM wrap
and a hybrid signature. It checks the one property that makes "hybrid" worth having:

| Scenario | Attacker gets | Payload secret? | Only sender's messages accepted? |
|---|---|---|---|
| `classical_broken` | X25519/P-384 and Ed25519 secret keys | must be **true** | must be **true** |
| `pq_broken` | ML-KEM and ML-DSA/SLH-DSA secret keys | must be **true** | must be **true** |
| `all_broken` (sanity check) | all of the above | must be **false** | must be **false** |

The third row shows that the model is not vacuously true.

**Key commitment (`keycommit.pvl`, added 2026-12-08).** Here the attacker *is* the sender (a
legitimate but malicious sender, attack class F-01). AES-256-GCM is modelled as not key-committing:
the attacker can build one ciphertext that authenticates under two keys to two chosen plaintexts.
Query: if recipients A and B both accept the same envelope, they used the same DEK.

| Scenario | Envelope | Result must be |
|---|---|---|
| `keycommit_v1` | v1 (§6), no commitment | **false**: ProVerif finds the two-DEK attack |
| `keycommit_v2` | v2 (§6.1), `commitment = HKDF(DEK, preHash)` checked before decryption | **true** |

Same DEK means one payload key; with deterministic AEAD decryption that is one plaintext, which is
the property SPEC.md §6.1 claims. The v1 row is the sanity check that the AEAD model really is
non-committing. `check.sh` fails CI unless every
result is as listed. Run: `bash formal/check.sh` (needs `proverif`; CI installs it with opam).

**STREAM payload (`stream.pvl`, added 2026-12-08).** Chunk `i` is AEAD under the per-envelope payload
key with nonce `i || last`. Bounded to envelopes of one or two chunks, enough to express truncation,
reordering, splicing between envelopes and appending after the final chunk.

| Scenario | Reader | Result must be |
|---|---|---|
| `stream_spec` | as SPEC.md §6 (record `i` opened with `nonce(i, last)`) | **true**, both queries: whatever is accepted as a complete plaintext was sent as exactly that |
| `stream_nolast` (sanity check) | ignores the `last` flag | **false**: truncation to the first chunk is found |

The streaming reader (§6.2) releases authenticated chunks before the end is known; the model covers
what it accepts as *complete*, which is what §6.2 promises (a truncated stream ends in an error).

**Rotation statement (`rotation.pvl`, added 2026-12-09).** SPEC.md §7.2: the authority's hybrid
signature under context `uvpq-rotation` plus the new key's proof of possession. The authority also
signs arbitrary messages under another context for anyone (chosen-message oracle). Q1: an accepted
rotation was issued by the authority. Q2: a rotation *to* the honest holder's key is accepted only if
that holder asked for it.

| Scenario | Attacker gets | Q1 | Q2 |
|---|---|---|---|
| `rotation_classical_broken` | authority's Ed25519 key | **true** | **true** |
| `rotation_pq_broken` | authority's ML-DSA/SLH-DSA key | **true** | **true** |
| `rotation_authority_broken` (sanity) | both authority keys | **false** | **true**: proof of possession still stops key substitution |
| `rotation_no_context` (sanity) | nothing, but the oracle signs under `uvpq-rotation` too | **false**: domain separation is what stops it | **true** |

**Rewrap (`rewrap.pvl`, added 2026-12-09).** The stored envelope passes through the attacker, who can
inject stanzas for the migrating key holder and replace the payload. Property: the DEK that `rewrap` wraps
for the new key is the DEK the sender sealed with.

| Scenario | Rewrap rule | Result must be |
|---|---|---|
| `rewrap_spec` | candidate DEK must match the v2 commitment and authenticate the payload (SPEC.md §6.1) | **true** |
| `rewrap_nocommit` (sanity) | payload authentication only | **false**: with a replaced payload, an injected stanza gets its DEK migrated |

**Context binding (`contexts.pvl`, added 2026-12-09).** Signed envelopes carry their context in the core and
sign under the reserved `uvpq-seal/<context>`; the same key also serves the public detached sign API.
Property: a plaintext accepted in context `y` was sealed in context `y`.

| Scenario | Public sign API | Result must be |
|---|---|---|
| `contexts_spec` | refuses reserved contexts (SPEC.md §5.2) | **true** |
| `contexts_noreserve` (sanity) | also signs under `uvpq-seal/*` | **false**: envelope signatures can be minted |

**Release verification (`release.pvl`, added 2026-12-09).** The k-of-n release-root scheme of
`rust/uvpq/src/release.rs`: pinned set of 3 roots, quorum 2 of *distinct* roots for the release-key statement
(plus the release key's proof of possession) and for root-set updates; manifests signed by the release key.
Q1: an installed manifest was published by UV. Q2: an accepted root-set update was issued by UV.

| Scenario | Attacker gets | Q1 | Q2 |
|---|---|---|---|
| `release_one_root_compromised` | one root key | **true** | **true** |
| `release_two_roots_compromised` (sanity) | two root keys (a quorum) | **false** | **false** |
| `release_no_distinct` (sanity) | one root key, updater skips the distinctness check | **false** | **false** |

**KEM combiner coverage (added 2026-12-10).** Which KEM suite is modelled where. All rows: secrecy against an
active attacker who also has chosen-ciphertext access to the recipient.

| Suite | Combiner | Model | Scenarios (expected result) |
|---|---|---|---|
| `0x0001` X-Wing | `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)` | `envelope_v2.pvl`: `comb(ssM, ssX, ctX, pkX)` is exactly this input shape (Kani `xwing_combine_preimage_matches_draft` pins the bytes) | `classical_broken` (true), `pq_broken` (true), `all_broken` (false) |
| `0x0002` MLKEM1024-P384 | CG/C2PRI: `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ label)` | `envelope_v2.pvl`, same `comb` symbol: the input shape is identical (ct_PQ not bound, as in X-Wing), the "X" component stands for P-384 | same three scenarios |
| `0x0003` ML-KEM-1024 | none (ss straight into the envelope KDF) | `pure_kem.pvl` | `pure_mlkem_intact` (true true), `pure_mlkem_broken` (sanity: false false, no classical backup, threat A4) |
| `0x0004` FrodoKEM-1344 + `0x0002` | UK universal: `SHA3-256(ss_F ‖ ss_T ‖ ct_F ‖ ct_T ‖ ek_F ‖ ek_T ‖ label)` | `diverse_kem.pvl`: `combU`, with `0x0002` modelled as one KEM "T" | `diverse_frodo_broken` (true true), `diverse_t_broken` (true true: ML-KEM-1024 and P-384 both gone, FrodoKEM alone keeps the DEK secret), `diverse_all_broken` (sanity: false false) |

The `pure_kem` and `diverse_kem` queries are, in order, secrecy of the DEK and secrecy of the payload; the DEK is
a private constant there (secrecy does not depend on its freshness). Signatures are left out of these two models.
The symbolic model treats each KEM as ideal, so it cannot tell the C2PRI combiner (which leaves `ct_PQ` out) from
the universal one (which binds both ciphertexts and keys): that difference is a computational IND-CCA argument
(hybrid-kems-12 §5.4/§5.5), not a symbolic one. What the models do show is that every hybrid suite keeps the DEK
secret when any single component is broken, and that the sanity rows fail as they must.

Limits, stated plainly:
- Symbolic model: primitives are perfect black boxes. It says nothing about the strength of
  ML-KEM, X25519 or ML-DSA themselves, about side channels or about implementation bugs.
- Key commitment is modelled symbolically: an HKDF collision is impossible in this model; in reality
  it costs about 2^128 work (SPEC.md §6.1). Byte-level behaviour is covered by
  `vectors/uvpq-keycommit-vectors.json`.
- STREAM is modelled for at most two chunks (no induction over length).
- Rotation: freshness and ordering of statements (§7.2 has no sequence number; applications order them)
  and key states (§7.3) are not modelled.
- Rewrap and contexts: signatures are single-algorithm here (the hybrid argument is in
  `envelope_v2.pvl`); rewrap gets the intact core on a private channel.
- Release: rollback/replay counters and expiry (monotonic local state) are not modelled; the code paths
  are covered by the TS <-> Rust release-verdict CI job. A stolen release key (below the roots) is out of scope.
- Not modelled: replay of an identical envelope within one context (an application concern:
  UV-PQ has no replay cache), key states (§7.3), side channels and implementation bugs.
- This is UV's own model, not an external audit or certification.

## UVChat UVSM post-quantum ratchet (`uvsm_pqr.pvl`)

One PQR epoch (ML-KEM key from the owner, ciphertext from the encapsulator, HMAC tags under `authKey_e`, epoch secret
from HKDF(ss, salt = authKey_e, info = e, H(pk), H(ct))) and the hybrid root step RK' = HKDF(DH_out || epochSecret,
salt = RK, info = e), as in UVChat's `UVSM-PQ-RATCHET.md` §1-2. The DH ratchet step is a KEM "X". In every scenario
the session state (authKey_e, RK) is handed to the attacker before the epoch: the question is post-compromise healing.

| Scenario | Attacker gets | Q1 message secret | Q2 message authentic | Q3 ct authentic |
|---|---|---|---|---|
| `uvsm_pqr_pcs_quantum` | state, X25519 key; passive during the KEM round | **true** | **true** | **true** |
| `uvsm_pqr_pcs_pq_broken` | state, ML-KEM breaking function; passive during the KEM round | **true** | **false** (see below) | **true** |
| `uvsm_pqr_pcs_all_broken` (sanity) | state, both families; passive | **false** | **false** | **true** (private delivery) |
| `uvsm_pqr_pcs_active` (sanity, the design's stated non-goal) | state, X25519 key; ACTIVE during the KEM round | **false** | **false** | **false** |

Finding (CI run 49636733425): with ML-KEM broken and the state leaked, the classical DH step heals secrecy but not
authenticity. The attacker knows RK and the epoch secret, injects its own DH ratchet key and forges messages under
the new root key. This is the classical double-ratchet property (healing needs a passive attacker during the healing
step), not a PQR defect; with ML-KEM intact (`pcs_quantum`) the epoch secret alone restores authenticity even
against an attacker who is active on the DH step. Reported to the UVChat lane and the assurance-lab register.

Not modelled: chunking and reassembly, the state machine (ACK, `observePeerEpoch`, downgrade check, the 3-epoch
window), persistence and restarts, groups, the dual-PRF property of HMAC (symbolic HKDF is a random oracle), and
Dart memory handling. UVChat's own design; not audited (crypto-assurance-lab register, annex §4b).

### Design proposal: identity-signed ratchet keys (`uvsm_pqr_auth.pvl`, 2026-12-15, not in UVChat code)

Goal: real post-compromise healing (secret AND authentic) when ML-KEM breaks, against an ACTIVE attacker.
Note on `uvsm_pqr.pvl`: there A's DH ratchet key reaches B authentically by assumption. If the attacker may replace
it, a leaked state plus a broken ML-KEM loses secrecy too, not only authenticity (`uvsm_pqra_pq_broken_nosig`).

Proposal (tiered, for cost): every new DH ratchet contribution is signed with the pinned Ed25519 identity key; every
PQR object (ML-KEM pk, ct; once per epoch) is signed with Ed25519 AND the pinned ML-DSA identity key, next to the
existing HMAC. Each signed message carries a kind label and the epoch value, so it cannot be replayed into another
epoch, session or role. The attacker is active on every message and always holds the session state.

| Scenario | Attacker gets | Q1 secret | Q2 authentic | Q3 ct authentic |
|---|---|---|---|---|
| `uvsm_pqra_pq_broken` | state; ML-KEM and ML-DSA broken (same lattice family) | **true** | **true** | **true** |
| `uvsm_pqra_quantum` | state; X25519 and Ed25519 broken | **true** | **true** | **true** |
| `uvsm_pqra_pq_broken_nosig` (baseline) | as `pq_broken` plus every identity key (= no signatures) | **false** | **false** | **false** |
| `uvsm_pqra_all_broken` (sanity) | state; every family broken | **false** | **false** | **false** |
| `uvsm_pqra_identity_leaked` (sanity) | state; identity keys stolen; X25519 broken | **false** | **false** | **false** |

`quantum` also removes the design's stated non-goal (§0): with the signatures, an active attacker holding the session
state (but not the identity keys) can no longer substitute the KEM key. Cost estimate (not measured on a device;
DEVICE_VERIFY_REQUIRED; the pinned UVChat identity is Ed25519 + ML-DSA-65, per the UVSM lane): +64 B per DH ratchet
step (in the payload: the header has no room); per epoch 2 x (3309 + 64) B = about 6.7 KB, about 270 B per message at
25 messages per epoch. A session subkey (certified by both identity keys over the handshake transcript) would need
ML-DSA-44 in the liboqs build, which is not there today. Compute: one ML-DSA sign and verify per side per epoch.

Open points before any code (UVSM lane, 2026-12-15): (1) **deniability**: signing ratchet keys with the long-term
identity gives third parties a transferable proof of participation, which deniable messaging protocols avoid and UVSM v1/v2 avoids
outside the handshake: a maintainer decision. A deniable alternative to model next: mix a static-ephemeral term into
each root step (the fresh ratchet secret against the peer's long-term identity key, a KEM to the peer's identity
ML-KEM key for the PQ half), which authenticates implicitly without signatures. (2) On constrained routes the
signature would be deferred like PQR material; until it arrives that DH step counts as attacker-active.

### Design proposal: implicit (deniable) authentication (`uvsm_pqr_deniable.pvl`, 2026-12-15, not in UVChat code)

No signatures after the handshake. Classical half (X3DH style, real Diffie-Hellman in the model): each root step
mixes g^(xy) with the static-ephemeral terms g^(bx) and g^(ay) (each side's fresh ratchet key against the other's
pinned identity DH key). PQ half (PQXDH/KEMTLS style): per epoch the owner also encapsulates to the peer's long-term
identity ML-KEM key and the encapsulator does the same back; both shared secrets go into the epoch secret.
Session state leaked, attacker active on every message. Q3 is false by design: nothing is accepted explicitly; a
substituted ciphertext only produces a key the attacker cannot use, which Q1/Q2 capture.

**No result yet (2026-12-24).** None of these scenarios has terminated in ProVerif (20 min each, and about 1.5 h
for the replicated ones), so the table below gives the DESIGN EXPECTATIONS, not results. They are not part of the
gating `check.sh`; `research_check.sh` (workflow `formal-research`, manual and weekly) runs each query alone with a
long limit, and only a printed ProVerif result counts.

| Scenario | Attacker gets | Q1 secret (expected) | Q2 authentic (expected) | Q3 (expected) |
|---|---|---|---|---|
| `uvsm_pqrd_pq_broken` | state; ML-KEM broken (incl. identity KEM keys) | **true** | **true** | false |
| `uvsm_pqrd_quantum` | state; X25519 broken (discrete log) | **true** | **true** | false |
| `uvsm_pqrd_pq_broken_no_static` (baseline) | as `pq_broken`, identity DH secrets public | **false** | **false** | false |
| `uvsm_pqrd_kci` | state; A's identity keys (DH + ML-KEM) | false (attacker may act as A) | **true**: B cannot be impersonated to A (no key-compromise impersonation, the known weakness of 2-member ring signatures per HDKEM, arXiv 2610.16100) | false |
| `uvsm_pqrd_all_broken` (sanity) | state; both families | **false** | **false** | false |
| `uvsm_pqrd_identity_leaked` (sanity) | state; identity keys; X25519 broken | **false** | **false** | false |

Comparison with the signed variant (expected results; both still to be confirmed on CI):

| Point | Signed (`uvsm_pqr_auth`) | Implicit (`uvsm_pqr_deniable`) |
|---|---|---|
| Authenticity heals when ML-KEM breaks (active attacker) | yes (Ed25519 on DH keys) | yes (static-ephemeral DH terms) |
| Deniability | lost: signatures are transferable proof of participation | kept: no signatures; both sides can compute every term (X3DH/PQXDH-style offline deniability, argued, not modelled) |
| Bytes per message (25 per epoch) | +64 B per DH step + about 270 B (ML-DSA-65) | classical 0 B (pinned identity keys); PQ 2 x 1088 B per epoch, about 87 B; one-time: identity ML-KEM-768 public key (1184 B) pinned per contact |
| Satellite / mesh | signature deferred: DH steps stay unauthenticated until an IP message | classical authentication costs 0 bytes, so it holds on constrained routes at once; PQ part deferred as today |

Requirement of the implicit variant: every UVChat identity gets a long-term ML-KEM-768 key, pinned like the
Ed25519 + ML-DSA-65 identity (UVChat pins those since 66fc3d0c), and a long-term X25519 identity DH key if v3 has none.
Key-compromise impersonation: scenario `uvsm_pqrd_kci` (Q2).

### Design proposal: PQ deniable asynchronous handshake (`uvsm_hs.pvl`, 2026-12-15, not in UVChat code)

**Correction (2026-12-24).** Results for these models exist only since run 51462697147 (2026-12-24). Before that, a
syntax error in `uvsm_hs.pvl` (`otherwise` in a standalone `reduc`) meant that no handshake model ever ran, so earlier
tables and earlier green runs said nothing about the handshake or the deniable models. The error is fixed.

The UVSM handshake is signed today (not deniable). Deployed PQ messaging handshakes keep mutual authentication on discrete log.
Proposal, KEM-only: A encapsulates to B's identity ML-KEM key (implicit authentication of B) and B's one-time
prekey; B's first reply encapsulates to A's identity ML-KEM key, so A is authenticated from its second message on
(delayed authentication, no signatures, deniable). Variant: a 2-member ring signature {A, B} on A's first message
(Gandalf/Shadowfax line), which authenticates message 0 too, at the price of key-compromise impersonation.
PQ half only; the real design hybridises each step with X25519 as in `uvsm_pqr_deniable.pvl`.

| Scenario | Attacker gets | Q1 msg0 secret | Q2 msg0 from A | Q3 msg2 from A | Q4 msg1 from B |
|---|---|---|---|---|---|
| `uvsm_hs_kem_spec` | nothing | **true** | false (inherent: anyone can encapsulate to B) | **true** | **true** |
| `uvsm_hs_kem_kci_a` | A's identity key | **true** | false | false (attacker is A) | **true** (no KCI) |
| `uvsm_hs_kem_kci_b` | B's identity key + prekey | false | false | **true** (no KCI) | false (attacker is B) |
| `uvsm_hs_kem_pq_broken` (sanity) | ML-KEM broken | false | false | false | false |
| `uvsm_hs_ring_spec` | nothing | **true** | **true** | **true** | **true** |
| `uvsm_hs_ring_kci_b` | only B's ring key | **true** | **false** (KCI: B's key forges "A") | **true** | **true** |

Reading: KEM-only is KCI-free but authenticates the initiator one round trip late; the ring variant authenticates
the first message but is open to KCI on it. Proposed rule: KEM-only, and the client treats message 0 as
"unverified sender" until B's reply round completes (shown in the UI), which costs no signature bytes.

## Code-level proofs (Kani)
The ProVerif models above are symbolic protocol models. Bounded model-checking proofs of the Rust code itself
(STREAM framing, KDF label separation, stanza binding, X-Wing combiner layout, decoder panic-freedom) are in
`KANI.md`; status: written, not yet run in CI.
