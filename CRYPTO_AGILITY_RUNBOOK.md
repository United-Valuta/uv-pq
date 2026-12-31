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
- Every product holds a signed state (Lab R8-13, 2026-12-31). Every statement lists the FULL set of suites revoked at
  its sequence: the cumulative rule enforces it, and a `restore` lists the suites still revoked. So the latest
  statement alone is the current state, whatever its reason:
  - a fresh install with nothing accepted may take any statement as its first state, including a `restore`;
  - reason `baseline` is a signed state that may list no suites (cumulative like the others), so products can ship
    one before any suite was ever revoked;
  - release verification refuses an empty state (no statement): TS `verifyRelease`, Rust `verify_release`, both CLIs
    (`--revocation none`) and the C ABI (NULL/0) return exit 3. A product that has no statement does not update.
  - Ship the current statement and its signatures in every installer; that is the floor against being served an
    older statement on first start. After that the sequence only moves forward.
- A newer root set only through signed updates (Lab R8-14). `verify_revocation_chain` / `verifyRevocationChain` and
  the C ABI `uvpq_revocation_verify` take the INSTALLED root set plus root-set update bundles, each signed by k roots
  of the set before it. A caller cannot hand in a newer root set it made itself: a forged set 2 in an update that
  only its own roots signed is refused with exit 12 (tests: `rust/uvpq-ffi/tests/revocation.rs`, vectors
  `forgedUpdate`). The raw `verify_revocation(root_set, ...)` trusts the set it is given; use it only with a set
  you verified yourself.
- Release suite revoked (`0x0102`): every verifier ships a pre-installed reserve release suite, `0x0104`
  (SLH-DSA-256s + Ed25519, hash-based). The roots, which are not revoked, certify a fresh release key in the reserve
  suite; the installed verifier accepts the recovery update signed with it. No software update and no exception are
  needed. A `0x0102` release key is refused as soon as `0x0102` is revoked. A root key can never be the release key.
- Root suite revoked (`0x0104`), root set WITH a reserve root suite (Lab R8 item 3, 2026-12-31; maintainers'
  decision). Root sets of format `uv-release-rootset/2` carry `reserveK` and `reserveRoots`: `0x0102` keys
  (ML-DSA-87 + Ed25519, a lattice family next to the hash-based `0x0104`). They are pre-installed with the root set.
  Keep their secret keys offline, with other custodians and in other places than the `0x0104` roots.
  - Before activation the reserve roots count for nothing on their own. Only the `0x0104` quorum certifies, updates
    and revokes.
  - Activation is the revocation statement that revokes `0x0104`. In a set with a reserve root suite it needs BOTH
    quorums: k `0x0104` roots and reserveK reserve roots.
  - After that revocation is accepted, the reserve roots alone decide: release-key statements, root-set updates,
    later revocations and a later `restore`. The `0x0104` roots no longer count. Release keys are then `0x0102`
    (the reserve release suite `0x0104` is revoked with it).
  - No re-install is needed. A reserve root can never be the release key.
  - Revoking both `0x0104` and `0x0102` refuses everything (exit 3). Recovery is then outside the updater.
  - Tests: `ts/test/reserve-root.test.ts`, `rust/uvpq/tests/reserve_root.rs`, revocation vectors with `pinned: 3`.
- Root suite revoked (`0x0104`), root set WITHOUT a reserve root suite (format /1): this also removes the reserve
  release suite. An installed verifier then refuses every release, and recovery is an installation outside the updater
  (re-install or re-pin with a new root set, keep the revocation state, then accept a `restore` statement or keep the
  suite off). Move production root sets to format /2 before relying on in-band recovery.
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

LAB rehearsal of the whole path: `node ts/tools/suite-drill.ts [--rust <release_verify binary>]`. Seven timed steps:
no revocation state refuses a release, then a signed baseline is stored and the release accepted (R8-13); drill
revocation of `0x0101`; a second statement revoking `0x0102` refuses a
`0x0102` release (exit 3 in TypeScript and the native CLI) and the recovery update under the reserve suite is
accepted; replay refused; rotation with the state kept still refuses `0x0102`; restore under the newer set, reached
from the pinned set through the signed update, accepted while a forged set-2 update is refused (R8-14), and the
`0x0102` release verifies again; a fresh install after the restore refuses with an empty state, takes the restore
(which keeps `0x0101` revoked) as its first state and then verifies. It shows the mechanism only.

Delivery to the products (R8 item 4, 2026-12-31): `ts/tools/revocation-feed.ts`.
- The feed is one static file, `uv-revocation-feed/1`. It holds the statement, its root signatures and the root-set
  updates needed from an installed set, and is published wherever products already fetch updates from.
- The feed itself is not trusted. Products verify it with `pullFeed` (`verifyRevocationChain` against the installed
  root set and the stored statement), store it atomically, then apply it. A mirror or the network can only withhold
  it; an older feed is a rollback, and a forged one is refused on quorum.
- `pack` / `pull` CLI, tests `ts/test/revocation-feed.test.ts`.
- Product side: pull at start and on a timer; on an error keep the stored state and retry; never fall back to "no
  revocation".

End-to-end measurement (LAB, simulated products): `node ts/tools/revocation-e2e.ts`.
- Six simulated fresh installs take the shipped baseline, then poll a loopback server.
- From the decision: 2 roots sign, the feed is published, and each product fetches, verifies, stores and refuses a
  `0x0101` signature with `POLICY`.
- One product is cut off for its first polls and catches up. One is first served a forged feed, which it refuses
  (exit 12).
- The report gives the measured latencies. It also gives the worst case for an ASSUMED product poll interval: sign +
  pack + poll interval + verify. That assumed interval is not a measurement. Real product lanes still have to wire
  the pull into their updaters and report their own times.

Rust port (2026-12-24): `uvpq::release::{parse_revocation, verify_revocation, apply_revocation}`, same canonical
bytes and rules. `vectors/uvpq-suite-revocation-vectors.json` (45 cases incl. 8 for the restore rule, 4 for R8-13, 1 for R8-14 and 8 for the reserve root suite, made and self-checked by
`ts/tools/gen-revocation-vectors.ts`) gives the same accept or refuse class in both (`rust/uvpq/tests/revocation.rs`).
C ABI: `uvpq_revocation_verify` (Lab R8-8) verifies a statement against the pinned root set plus signed root-set
updates (R8-14) and the accepted one (NULL/0 = none yet, a fresh install); `uvpq_release_verify` takes the accepted
statement and refuses NULL/0 (R8-13; a non-NULL pointer with length 0 is refused, R8-10).
The Dart, Python, Go, Swift and JVM bindings do not wrap either function yet. Not done yet: those wrappers, the
pull wired into each product's updater (the feed and the LAB measurement exist), and a drill with the product lanes.

## Servers that decapsulate attacker-chosen ciphertexts (2026-12-23)

A decryption-failure oracle needs many failed decapsulations under ONE long-term key (Lund, USENIX Security 2026:
about 2,950 queries for ML-KEM-768 in their setting). Where a server opens envelopes or KEM ciphertexts from
untrusted senders with a long-term key: rotate that key on a schedule (steps 1-5 above, same suite), count failed
opens (`NO_KEY` / `AUTH`) per sender and per key, and throttle or block a sender that exceeds a small budget. Prefer
ephemeral or per-session KEM keys where the protocol allows it. These are deployment rules; the library does not
rate-limit by itself.
