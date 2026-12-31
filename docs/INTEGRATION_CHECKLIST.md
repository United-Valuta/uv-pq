# Integration checklist for relying parties

UV-PQ checks what it is given. Some guarantees only hold if the application around it keeps state and passes it
back in. This page lists those duties in one place. Status: preview; reviewed by an internal red team (LAB), no
independent audit.

## 1. State you must store and pass back

| What | Store | Check with | Without it |
|---|---|---|---|
| Key rotation (per key line) | `RotationState` returned by the ordered check | `verifyRotationOrdered` / `verify_rotation_ordered` | an older, validly signed rotation can be replayed and undo a compromise rotation |
| Agent tool-call log (per session) | `SessionHeadState` returned by the ordered check | `verifyToolCallLogOrdered` / `verify_tool_call_log_ordered` | an older head with a log cut off to match it passes |
| Suite revocation | the last accepted revocation (sequence + statement) | `verifyRevocation` / `verify_revocation`; pass the same state to the release verifier (`revocation` / `--revocation`) | an older revocation can be replayed and a revoked suite comes back |
| Release roots | the newest root set you accepted, and its digest | the release verifier state file | an older root set, or a fork under the same version |

Rules for all four:
- Persist the returned state after every accepted statement, atomically, before you act on it.
- On any error keep the state you had. The library never changes the state you pass in.
- One state per line, session or root set. Never share one state across lines.
- After a root-set rotation, KEEP the revocation state and keep applying it. Restarting the state would let a broken
  suite back in. A suite comes back only through a `restore` statement signed by the quorum of the newer root set
  (Lab R8-9); any other statement under the new set must still list every suite already revoked.
- Check a statement before you store it: `verifyRevocation` / `verify_revocation` / C ABI `uvpq_revocation_verify`.
  Never store bytes you did not verify: whoever supplies them could stop all updates.
- The release state file does not record that a revocation was accepted (Lab R8-12). Keep the revocation state in
  durable storage next to it.
- A fresh install needs a signed revocation state before its first update (Lab R8-13). Ship the current statement
  and its signatures in the installer (a `baseline` statement listing no suites if nothing was ever revoked), verify
  it on first start with `uvpq_revocation_verify` / `verifyRevocationChain`, and store it. With no state the release
  verifier refuses every release (exit 3).
- Verify statements against the INSTALLED root set plus the signed root-set updates you hold (Lab R8-14):
  `verifyRevocationChain` / `verify_revocation_chain` / C ABI `uvpq_revocation_verify(root_set, root_updates, ...)`.
  Never build a newer root set from bytes you were handed and pass it as the pinned set.
- Pin a root set of format `uv-release-rootset/2` (with a reserve root suite, `0x0102`) in new installs, so that a
  revocation of `0x0104` does not force a re-install (runbook section F). Nothing else changes for the product: the
  verifier picks the roots that decide from the accepted revocation.
- Delivery (R8 item 4): fetch the revocation feed (`uv-revocation-feed/1`, `ts/tools/revocation-feed.ts`) at start
  and on a timer, verify it with `pullFeed` (or parse it and call `uvpq_revocation_verify` with its statement,
  signatures and root-set updates), store the statement atomically, then apply it. On a fetch or verify error keep
  the stored state and retry; an unreachable feed never means "no revocation". Report the poll interval you use: the
  72-hour target needs sign + publish + poll interval + verify to stay under 72 hours.
- Pass the accepted revocation to the release verifier: `verifyRelease({ revocation })`, Rust
  `VerifyArgs { revocation }`, the CLIs' `--revocation <statement>` and the C ABI `uvpq_release_verify(...,
  revocation, revocation_len, ...)`. All four require it, and all four refuse an empty state (`none`, NULL/0) with
  exit 3 (Lab R8-13); a non-NULL pointer with length 0 is refused as exit 1.
  Revoking the release suite (0x0102) leaves the pre-installed reserve release suite (0x0104): the recovery update,
  signed by a reserve release key that the roots certify, is accepted. Revoking the root suite (0x0104) refuses every
  release, including the update that would fix it: recovery is a re-install or re-pin outside the updater (runbook
  section F). Never drill 0x0104 on installed products.

## 2. Errors that are evidence

- `equivocation:` (rotation or session head) means the signing key signed two different histories. Keep both
  statements (the stored one is in the state) and treat the key as compromised.
- Report every failure to the other party in one uniform way (one error, same timing, no reason). In particular,
  for the raw KEM API an invalid classical element fails with an error while a modified ML-KEM or FrodoKEM ciphertext
  yields a pseudorandom secret; do not answer the two differently. The envelope API already ends both in `NO_KEY`.

## 3. Options that weaken a check

- Envelopes: keep the secure defaults. Accepting unsigned envelopes or format v1 is for named legacy data only; see
  DEVELOPER_GUIDE section 1a. In TypeScript, Python, Dart and .NET, `requireSignature: false` accepts unsigned
  envelopes; in Rust it does not on its own.
- Standalone rotation checks (`verifyRotation`, kind `0x30`) report `antiRollback: false`. Never update a stored
  state from them.
- `verifyMany` returns one boolean per signature and does not count signers. For k-of-n use `verifyQuorum`.

## 4. What the library does not decide for you

- Time: `timeMs` / `issuedAtMs` fields are what the signer claims. Order comes from sequence numbers and the hash
  chain. Use times as information, not as ordering.
- Long sessions and key rotation: a tool-call log is verified against one signing key. If a session can outlive
  that key, verify the log in segments, one per key, and link the segments with the rotation statement for that key.
- Content: a chain proves order, structure and hashes. To check what was said or published, keep the raw inputs,
  outputs or media and run `verifyToolCall` / `verifyMedia` against them.
- Truth: a signature shows which key signed which bytes. It does not show that the content is true, or that an AI
  agent was not misled by its input.
- Freshness of what you were given: the library checks against the newest state you hold. Getting the newest
  statements to the verifier (distribution, monitoring, alerts) is part of your system.
