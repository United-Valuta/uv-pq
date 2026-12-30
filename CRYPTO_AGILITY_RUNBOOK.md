# UV-PQ crypto-agility runbook: switching profiles and rotating keys

Status 2026-12-09. Every step below is executed by `ts/test/agility.test.ts` (2/2 pass locally, TS reference on
OpenSSL 3.5). The Rust core has the same objects (`issue_rotation`, `verify_rotation`, `rewrap`, `Keyring`,
`Policy`). Which product moves when, and to which profile, is a product decision; this is the procedure.

Profiles (SPEC §3): `INTERACTIVE` (X-Wing 0x0001, ML-DSA-65+Ed25519 0x0101), `LONG_LIVED` (ML-KEM-1024+P-384
0x0002, ML-DSA-87+Ed25519 0x0102, root SLH-DSA-SHA2-256s+Ed25519 0x0104), `PURE_PQ` (ML-KEM-1024 0x0003,
ML-DSA-87 0x0105; opt-in, CNSA 2.0 end state, verified only under `CNSA2_POLICY`).

## A. Planned profile switch (reason `SuiteMigration`)

| Step | Action | Must hold (tested) |
|---|---|---|
| 0 | Have a pinned **authority** key (long-lived root, 0x0104) that relying parties already trust. | Rotation statements from any other key are refused. |
| 1 | Generate the new profile's keys. Issue a **sequenced rotation statement** per key line: `issueRotationSequenced({authority, oldKey, newKey, newSecret (signing keys), issuedAtMs, oldKeyNotAfterMs, reason: SuiteMigration, sequence})`, sequence 1, 2, ... per line. Publish it. Do not use the unsequenced `issueRotation` here: a relying party cannot refuse a replay of it. | Relying parties call `verifyRotationOrdered` against the pinned authority and their stored `RotationState`, and store the returned state, before trusting the new key; an older or conflicting statement is refused (`rollback:`, `equivocation:`). A changed byte fails. A signing-key rotation without the new key's proof of possession is refused when issued. |
| 2 | Add the new key to the **keyring** as active. The old key becomes `decrypt-only` automatically. | New data is sealed only to the active key. The active key cannot be retired. |
| 3 | **Rewrap** every stored envelope: `rewrap(env, {using: keyring.usable(kind), add: [new], remove: [oldKid]})`. Payloads are not re-encrypted. | Each object opens with the new key and gives the same plaintext; its only stanza is the new suite; the old key gets `NO_KEY`. |
| 4 | When nothing needs the old key, **retire** it. | Retired keys are no longer offered for opening. |
| 5 | **Narrow the verifier policy** (e.g. `CAT5_POLICY` after moving to LONG_LIVED). | Old-suite signatures and envelopes are refused (`POLICY`); new ones accepted. Archives that must stay verifiable are verified under the policy that admitted them, deliberately and separately. |
| 6 | The same procedure moves LONG_LIVED to `PURE_PQ` (KEM 0x0003, SIG 0x0105) when that is decided. | Pure objects open/verify under `CNSA2_POLICY`; hybrids are refused there; the default (hybrid) policy refuses pure signatures. The switch is explicit on both ends, never silent. |

Order matters: rewrap (3) before retire (4) before policy narrowing (5). Narrowing first locks you out of data
that was not rewrapped yet.

## B. Scheduled rotation within one profile (reason `Scheduled`)

Steps 1–4 of A with the same suite. Choose `oldKeyNotAfterMs` = the overlap window your clients need to pick up
the new key; after it the old key is history (decrypt-only / verify-only for objects dated before it).

## C. Compromise (reason `Compromise`)

1. Issue the rotation with `oldKeyNotAfterMs = issuedAtMs` (no overlap). Tested: the library refuses
   `oldKeyNotAfterMs < issuedAtMs`.
2. Rewrap (A3) immediately with the new key; retire the old key (A4).
3. Acceptance rule in the application: a signature by the old key is accepted only for objects whose
   **trusted** timestamp (not one the signer chose) is before `oldKeyNotAfterMs`. Tested as a rule; the
   source of trusted time is the product's.
4. If an attacker may have had the old KEM secret: data sealed to it before rotation must be treated as
   exposed. Rewrapping does not undo exposure; re-encrypting under fresh data keys (open + seal) is required.

## D. What a switch does not do

* It does not move data the store never sees (copies held by clients, backups elsewhere): inventory them first.
* Rewrap keeps the envelope version; moving v1 envelopes to v2 needs open + seal.
* A new algorithm (e.g. a future HQC or FN-DSA suite) is a code change plus a new suite id, not a runbook step.
  It enters through a release, then this runbook moves data to it.

## E. Watch items (2026-12-10)

* **SHA-2 and hash-based signatures (unreviewed claim).** A pqc-forum post of 2026-11-20 claims SHA-2 herding attacks
  against LMS/XMSS. Nobody has reviewed it, and whether it touches SLH-DSA-SHA2 (`0x0103`, `0x0104`) is unknown.
  Nothing changes now. Fallback if a reviewed result affects SLH-DSA-SHA2: a new root suite with SLH-DSA-SHAKE-256s
  (FIPS 205, same security category) + Ed25519, under a new suite id (code change + release, not implemented today),
  then procedure C for the release roots (the k-of-n root set re-pins through a quorum-signed root-set update).
* **NIST deprecation timeline.** NIST said on 2026-12-04 that it will publish a revised, more aggressive deprecation
  timeline for quantum-vulnerable algorithms. When it appears, re-date the classical-only items in UV's ECC response
  plan (internal) against it.

## F. Turning one suite off everywhere: signed suite revocation and the 72-hour drill

Mechanism: `ts/tools/suite-revocation.ts` (2026-12-15, tests `ts/test/suite-revocation.test.ts` 5/5).
- A revocation statement lists suite ids to refuse. It is signed by k distinct roots of the pinned release root set,
  under context `uv-release/suite-revocation`.
- A verifier applies it with `applyRevocation(policy, r)`. Objects in a revoked suite then fail with `POLICY`.
- It is refused on: rollback (lower sequence), equivocation (other bytes at the same sequence), a silent un-revoke
  (each statement must keep every earlier revoked suite), an unknown suite, non-canonical bytes, too few roots, or
  another root-set version.
- Restore rule (Lab R8-9, 2026-12-30). A suite comes back only through a statement with reason `restore`:
  - signed by k roots of a NEWER root set than the one the accepted statement was made under (a root ceremony);
  - it lists the suites that stay revoked, and may list none;
  - `restore` under the same root set is refused, and so is a statement for an older root set than the accepted one
    (rollback);
  - a root-set rotation by itself restores nothing. Keep the revocation state across the rotation; it keeps applying
    until a newer statement is accepted (R8-3).
- Release suite revoked (`0x0102`): every verifier ships a pre-installed reserve release suite, `0x0104`
  (SLH-DSA-256s + Ed25519, hash-based). The roots, which are not revoked, certify a fresh release key in the reserve
  suite; the installed verifier accepts the recovery update signed with it. No software update and no exception are
  needed. A `0x0102` release key is refused as soon as `0x0102` is revoked. A root key can never be the release key.
- Root suite revoked (`0x0104`): this also removes the reserve. An installed verifier then refuses every release, and
  recovery is an installation outside the updater (re-install or re-pin with a new root set, keep the revocation
  state, then accept a `restore` statement or keep the suite off). There is no reserve root suite today; adding one is
  a maintainers' decision.
- **Never drill `0x0104` on installed products** (their updates stop). Drill `0x0102` there only with the reserve
  release key ready. Rehearse both in a throwaway LAB first (`ts/tools/suite-drill.ts`).
- Revoking every suite of one kind refuses everything of that kind. That is the intended fail-closed result.

Drill target: within 72 hours of a decision, no UV verifier accepts the drilled suite.
1. Who decides: the maintainers set the drill date and the drilled suite.
2. UV-PQ signs a statement with reason `drill`, so it can never be mistaken for a break. This is LAB/staging first;
   production only with the maintainers' release approval.
3. Each product lane:
   - ships or loads the statement;
   - shows that an object made in the drilled suite is refused with `POLICY`;
   - shows that the fallback suite still works;
   - reports the time it took.
4. The drill passes when every lane reports within 72 hours.
5. Afterwards: keep the suite off, or restore it under the rule above (root ceremony for a newer root set, then a
   `restore` statement signed by its quorum). Record the measured times here.

LAB rehearsal of the whole path: `node ts/tools/suite-drill.ts [--rust <release_verify binary>]`. Six timed steps:
2-of-3 root set and release accepted; drill revocation of `0x0101`; a second statement revoking `0x0102` refuses a
`0x0102` release (exit 3 in TypeScript and the native CLI) and the recovery update under the reserve suite is
accepted; replay refused; rotation with the state kept still refuses `0x0102`; restore under the newer set accepted
and the `0x0102` release verifies again. It shows the mechanism only; distribution of
statements to the products is not built.

Rust port (2026-12-24): `uvpq::release::{parse_revocation, verify_revocation, apply_revocation}`, same canonical
bytes and rules. `vectors/uvpq-suite-revocation-vectors.json` (33 cases incl. 9 for the restore rule, made and self-checked by
`ts/tools/gen-revocation-vectors.ts`) gives the same accept or refuse class in both (`rust/uvpq/tests/revocation.rs`).
C ABI: `uvpq_revocation_verify` (Lab R8-8) verifies a statement against the pinned root set and the accepted one;
`uvpq_release_verify` takes the accepted statement (NULL/0 = none; a non-NULL pointer with length 0 is refused, R8-10).
The Dart, Python, Go, Swift and JVM bindings do not wrap either function yet. Not done yet: those wrappers,
distribution of statements to apps, and a drill with the product lanes.

## Servers that decapsulate attacker-chosen ciphertexts (2026-12-23)

A decryption-failure oracle needs many failed decapsulations under ONE long-term key (Lund, USENIX Security 2026:
about 2,950 queries for ML-KEM-768 in their setting). Where a server opens envelopes or KEM ciphertexts from
untrusted senders with a long-term key: rotate that key on a schedule (steps 1-5 above, same suite), count failed
opens (`NO_KEY` / `AUTH`) per sender and per key, and throttle or block a sender that exceeds a small budget. Prefer
ephemeral or per-session KEM keys where the protocol allows it. These are deployment rules; the library does not
rate-limit by itself.
