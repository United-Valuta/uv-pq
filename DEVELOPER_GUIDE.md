# United Valuta PQ — developer guide

UV-PQ v1 gives you four things: **encrypt for someone** (envelope), **sign**,
**rotate keys**, and **store secret keys safely**. Built on NIST FIPS 203/204/205
(ML-KEM, ML-DSA, SLH-DSA), always hybrid with X25519, P-384 or Ed25519. Not yet externally audited.

Requirements (TypeScript/Node reference): Node ≥ 24.7 (OpenSSL ≥ 3.5). No npm dependencies.

```ts
import * as uv from './uv-pq/ts/src/index.ts';
uv.assertBackend(); // throws if the runtime lacks FIPS 203/204/205
```

## 0. Choose a profile first

Decide what a key is **for**, then let the profile pick the suites (SPEC §3.1):

```ts
const archiveKey = uv.generateKemKeyForProfile(uv.Profile.LONG_LIVED);   // KEM 0x0002 MLKEM1024-P384
const authority  = uv.generateSigKeyForProfile(uv.Profile.LONG_LIVED);   // SIG 0x0102 ML-DSA-87 + Ed25519
const root       = uv.generateSigKeyForProfile(uv.Profile.LONG_LIVED, { root: true }); // SIG 0x0104 SLH-DSA-256s + Ed25519
const sessionKey = uv.generateKemKeyForProfile(uv.Profile.INTERACTIVE);  // KEM 0x0001 X-Wing
```

| Profile | Use it for | KEM | SIG |
|---|---|---|---|
| `LONG_LIVED` | **data at rest, backups, mail store, cloud objects, rotation statements, identity/authority keys** | `0x0002` MLKEM1024-P384 (ML-KEM-1024 + P-384) | `0x0102` ML-DSA-87 + Ed25519 (roots: `0x0104`) |
| `INTERACTIVE` | sessions, chat messages, tokens, short-lived or size-sensitive data | `0x0001` X-Wing (ML-KEM-768 + X25519) | `0x0101` ML-DSA-65 + Ed25519 |

Why: anything stored for years is what an attacker can record now and try to decrypt later, so it gets
the category-5 suites. Cost: a `LONG_LIVED` recipient adds 1665 B of KEM ciphertext per envelope
(X-Wing: 1120 B), and its public key is 1665 B (X-Wing: 1216 B).

Defaults did **not** change: `generateKemKey()` without an argument is still X-Wing, so existing code
keeps producing the same suite. Move stored data to a `LONG_LIVED` key with `rewrap` (§3); the payload
is not re-encrypted. Rust: `uvpq::Profile::LongLived`, `generate_kem_key_for`, `generate_sig_key_for`;
C ABI: `uvpq_kem_generate_suite(UVPQ_KEM_MLKEM1024_P384, ...)`; WASM/Dart/JVM: `generateKemKey(suite)`.

MLKEM1024-P384 follows draft-irtf-cfrg-concrete-hybrid-kems-04, an Internet-Draft that can still change
before it becomes an RFC; if it does, the new form gets a new suite id and old objects stay readable.

## 0a. Relying-party integration checklist
Some guarantees hold only if your application keeps state and passes it back. In short (full list with the reasons:
[docs/INTEGRATION_CHECKLIST.md](docs/INTEGRATION_CHECKLIST.md)):
- **Store and move state forward:** `RotationState` per key line, `SessionHeadState` per agent session, the last
  accepted suite revocation, and the newest accepted root set. Persist the returned state after every accepted
  statement; on an error keep the old one. After a root-set rotation, keep the revocation state and keep applying
  it; a suite comes back only through a `restore` statement signed under the newer root set (Lab R8-9). Verify a
  statement before storing it (C ABI `uvpq_revocation_verify`, against the installed root set plus signed root-set
  updates, Lab R8-14). Ship the current statement in the installer: with no stored statement the release verifier
  refuses every release (Lab R8-13). Pass it to the release verifier too (`revocation` /
  `--revocation`, C ABI `revocation` argument).
- **`equivocation:` is evidence:** the key signed two histories. Keep both statements and treat the key as compromised.
- **Key rotated mid-session:** a tool-call log is checked against one signing key. Verify it in segments, one per
  key, and link the segments with the rotation statement for that key.
- **Order, not clocks:** `timeMs` / `issuedAtMs` are what the signer claims. Sequence numbers and the `prev` chain
  decide the order.
- **Content needs the raw data:** the chain proves order, structure and hashes. Keep raw inputs, outputs or media if
  you must later show what was said or published (`verifyToolCall`, `verifyMedia`).
- **One uniform failure:** with the raw KEM API, an invalid classical element errors while a modified ML-KEM or
  FrodoKEM ciphertext gives a pseudorandom secret. Answer the other party the same way in both cases (see "Raw KEM").

## 1. Encrypt a message or file

```ts
const bob = uv.generateKemKey();                    // keep bob (secret) private
const env = uv.seal(fileBytes, { context: 'uv-cloud/object', recipients: [bob.publicKey] });
const { plaintext } = uv.open(env, { context: 'uv-cloud/object', keys: [bob] });
```
- `context` is mandatory and must match on open. Use `<product>/<purpose>`, e.g.
  `uv-mail/body`, `uvchat/attachment`, `uv-backup/archive`.
- Many recipients: pass several public keys (max 1024).
- Sender authenticity: add `signer: aliceSigKey` to `seal`, and on `open` pass
  `signers: [alicePub], requireSignature: true`.
- Envelopes are written in format **v2** (key-committing, SPEC §6.1): every recipient of one envelope
  reads the same plaintext or gets an error. v1 envelopes are **refused** unless you opt in (section 1a);
  `opened.version` tells you which version you opened.
  Writing v1 (`seal(..., { version: 1 })`, Rust `seal_v1`) is **deprecated** and only for peers that
  cannot read v2 yet; `rewrap` keeps an envelope's version, so moving stored v1 data to v2 is open + seal.
  C ABI, WASM, Dart and JVM always write v2.

### 1a. Legacy v1 and unsigned envelopes: the two options that weaken `open`

Both are off by default, and both exist only for migration or for data that was never signed. Turning either on
for all calls silently removes a protection: v1 is not key-committing (recipients of one envelope can read different
plaintexts), and accepting unsigned envelopes lets an attacker strip the signature from a signed one.

- Use them in **one named legacy path** (e.g. `readArchivedV1(...)`), never in a shared options object.
- In an authenticated path, check the result as well: `opened.version === 2` and a signer is present.
- Re-seal what you read with v1 as v2 (open + seal); v1 support will be removed in a later major version.

The same choice has a different shape per binding. This table is the reference:

| Binding | Default (safe) | Accept unsigned although `signers` is given | Accept legacy v1 |
|---|---|---|---|
| TypeScript | `requireSignature` not set | `requireSignature: false` | `allowV1: true` |
| Rust | `require_signature: false, allow_unsigned: false` | `allow_unsigned: true` | `allow_v1: true` |
| C ABI | `require_signature` low bits `0` | low bits `2` | `\| UVPQ_OPEN_ALLOW_V1` |
| Go | `0` | `2` | `\| OpenAllowV1` |
| Python | `require_signature=None` | `require_signature=False` | `allow_v1=True` |
| Dart | `requireSignature` not set | `requireSignature: false` | `allowV1: true` |
| .NET | `requireSignature: null` | `requireSignature: false` | `allowV1: true` |
| JVM | `requireSignature` `false` (= default) | not offered | `allowV1` `true` |

Note the trap: in Rust `require_signature: false` is the safe default, while in TypeScript, Python, Dart and .NET
`requireSignature: false` **accepts unsigned envelopes**. In those bindings leave the option unset unless you mean
it. Aligning the names across bindings is planned; until then this table is authoritative.

## 2. Sign and verify

```ts
const k = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const sig = uv.sign(k, 'uv-auth/access-token', tokenBytes);
uv.verify(k.publicKey, 'uv-auth/access-token', tokenBytes, sig); // true / false
```
Pick the suite by purpose:
| Purpose | Suite |
|---|---|
| tokens, messages, API requests | `MLDSA65_ED25519` |
| identities that live for years, treasury policies, rotation statements (`LONG_LIVED`) | `MLDSA87_ED25519` |
| root keys, release/update signing (rarely used, long-lived) | `SLHDSA128S_ED25519` (slow to sign, ~1–3 s; fast verify) |
| roots of trust that must outlive everything else (category 5) | `SLHDSA256S_ED25519` (sign ~4.5 s on a laptop, 29.9 kB signature; verify ~7 ms) |

Restrict verifiers: `uv.verify(pub, ctx, msg, sig, { kem: [], aead: [], sig: [uv.SigSuite.SLHDSA128S_ED25519] })`.

### 2a. Pure PQ (CNSA 2.0 end state, opt-in; toward preview.10)
Hybrid is the default and stays the default. Use pure suites only where a rule requires dropping the classical part.
```ts
const kem = uv.generateKemKeyForProfile(uv.Profile.PURE_PQ);   // 0x0003 ML-KEM-1024
const sig = uv.generateSigKeyForProfile(uv.Profile.PURE_PQ);   // 0x0105 ML-DSA-87
const env = uv.seal(data, { context: 'uv-x/doc', recipients: [kem.publicKey], signer: sig });
uv.open(env, { context: 'uv-x/doc', keys: [kem], signers: [sig.publicKey], policy: uv.CNSA2_POLICY });
```
Readers must pass `CNSA2_POLICY` (Rust `Policy::cnsa2()`, C `uvpq_verify_cnsa2`); the default policy refuses
pure objects with `POLICY`, and `CNSA2_POLICY` refuses hybrid ones. Without the classical component a break of
ML-KEM/ML-DSA has no fallback. Using these algorithms is not a CNSA 2.0 or FIPS 140-3 compliance claim.

### 2b. EU strict policy (opt-in)
For deployments that want only suites whose components ECCG ACM v3.0 lists (docs/EU_PROFILE.md):
```ts
uv.open(env, { context: 'uv-x/doc', keys: [kem], signers: [sig.publicKey], policy: uv.EU_STRICT_POLICY });
uv.verify(pub, 'uv-x/doc', msg, sig, uv.EU_STRICT_POLICY);
```
Rust: `Policy::eu_strict()`. Refuses SLH-DSA-128s (0x0103) and the pure suites with `POLICY`; generate keys with
X-Wing or ML-KEM-1024 + P-384 and ML-DSA-65/87 + Ed25519 or SLH-DSA-256s + Ed25519. The default policy is unchanged.
This is not a certification claim.

## 3. Rotate keys

```ts
const ring = new uv.Keyring();
ring.add(oldKey);           // active
ring.add(newKey);           // newKey active, oldKey -> decrypt-only
const moved = uv.rewrap(env, { using: ring.usable(uv.Kind.KemSecretKey), add: [newKey.publicKey], remove: [oldKey.publicKey.kid] });
// after every stored object is moved:
ring.retire(oldKey.publicKey.kid);
```
Publish the change with a signed, sequenced statement and check it against a stored state (the form to use):
`uv.issueRotationSequenced({ authority, oldKey, newKey, newSecret?, issuedAtMs, oldKeyNotAfterMs, reason, sequence })`
and `uv.verifyRotationOrdered(statement, authorityPub, state)`.

The older `uv.issueRotation` / `uv.verifyRotation` pair checks one statement in isolation and reports
`antiRollback: false`. A relying party that follows a key over time must also refuse an older statement replayed
later, or a compromise rotation can be undone. Use the sequenced form for that:
`uv.issueRotationSequenced({ ..., sequence })` (1, 2, ... per key line) and
`uv.verifyRotationOrdered(statement, authorityPub, state)` with a stored `RotationState`
(`uv.newRotationState(authorityKid, firstKeyKid)` for a new line). Store the returned state after every accepted
statement. It refuses an older sequence (`rollback:`), a different statement with the same sequence
(`equivocation:`: keep both statements and alert, the authority key signed two histories), a statement that does not
start from the current key (`chain:`), a retired key coming back (`re-activation:`) and any legacy kind-0x30
statement (`downgrade:`). Only a result of the ordered check has `antiRollback` true; `verifyRotation` results
have it false and must never be used to update a stored state. Rust:
`issue_rotation_sequenced`, `verify_rotation_ordered`, `RotationState`.

## 4. Store secret keys

```ts
const blob = uv.protectSecretKey(key, { kek: kmsProvided32Bytes }, 'mail-server-2026');
const { key } = uv.unprotectSecretKey(blob, { kek }, uv.Kind.KemSecretKey);
// for people: { passphrase } (Argon2id, 64 MiB default)
```
Never put secret keys, KEKs or passphrases in source, logs, or environment files committed to git.

### 4a. Hardware-wrapped keys on phones (toward preview.10, SPEC §8 method 3)
A secret key is sealed under a random DEK; a key that never leaves the phone's secure hardware (Android StrongBox
or TEE Keystore, Apple Secure Enclave) wraps that DEK. A copied blob is useless without that device's hardware key.
```ts
const hw: uv.HardwareWrap = {
  platform: uv.HwPlatform.AndroidStrongBox, alias: 'uv.wallet.v1',
  wrap: (dek, aad) => keystoreAesGcmEncrypt(dek, aad),     // MUST authenticate aad; throw on any failure
  unwrap: (wrapped, aad) => keystoreAesGcmDecrypt(wrapped, aad),
};
const blob = uv.protectSecretKey(key, { hardware: hw }, 'device');
const { key: again } = uv.unprotectSecretKey(blob, { hardware: hw }, uv.Kind.SigSecretKey);
```
- Fails closed: a locked device, missing user authentication, an invalidated key, another alias or platform, or a
  callback that throws or returns the wrong size all give `KEY`. There is no software fallback.
- Protect checks that the hardware can unwrap what it just wrapped before it returns the blob.
- The platform byte is what the app claims; it is not attestation. Check Keystore `securityLevel` (see
  `platform/android/UvPqHardwareWrap.kt`) before you choose `AndroidStrongBox`.
- Android from Kotlin: `UvPq.protectWithHardware(secret, UvPq.HW_ANDROID_STRONGBOX, alias, callback, label)` with a
  `UvPqHwCallback`; the callback runs synchronously on the calling thread (call it from a background thread).
  C/Swift: `uvpq_protect_hw` / `uvpq_unprotect_hw` with `uvpq_hw_callbacks`.
- Status: tested with software doubles in CI; not yet run on a real phone.

## 5. Errors
Everything throws `UvPqError` with a stable `code`: `DECODE`, `VERSION`, `SUITE`,
`POLICY`, `CONTEXT`, `NO_KEY`, `AUTH`, `TRUNCATED`, `UNSIGNED`, `SIGNER_UNKNOWN`,
`BAD_SIGNATURE`, `KEY`, `BACKEND`. Treat every error as "reject"; never retry with a weaker policy.

## 6. Tests you can run
```
cd uv-pq/ts
node --test test/*.test.ts     # unit, X-Wing + MLKEM1024-P384 KATs, liboqs cross-check, v1 vectors, fuzz smoke
node test/fuzz.ts 5000         # longer fuzz
node tools/ct-check.ts         # indicative timing check
```

## 7. Other languages
| Platform | Use | Proof |
|---|---|---|
| Node/server | `ts/` (OpenSSL 3.5) | 26 tests |
| Rust (server, desktop, wallet core) | `rust/uvpq` | 6 tests incl. X-Wing KAT, liboqs, vectors, 60k-round fuzzer |
| Flutter / Dart (app, UVChat) | `dart/uvpq` over `uvpq_ffi` | 5 tests, opens TS-made vectors |
| Android / Kotlin / Java | `jvm/` (`com.unitedvaluta.pq.UvPq`) over `uvpq_ffi --features jni` | 67 checks on JDK 21 (incl. hardware wrap via `UvPqHwCallback`) |
| Browser / Web Workers | `wasm/uvpq-wasm.mjs` + `uvpq_ffi.wasm` | 4 tests in Node incl. two-way interop with `ts/` |
| iOS / Swift, C, C++ | `swift/` (SwiftPM) over `rust/uvpq-ffi/include/uvpq.h` | Swift wrapper tested in CI on Linux; Apple builds need a Mac |
| Python, Go | `python/uvpq`, `go/uvpq` over the C ABI | tests written, run in CI (`bindings`) |

Every implementation must pass the vector files in `uv-pq/vectors/` (X-Wing, MLKEM1024-P384, liboqs cross-check, UV-PQ v1).
Android arm64, armv7 and x86_64 libraries are built with NDK 27; the arm64 and armv7 builds ran on a
Galaxy A54. iOS needs Xcode (macOS). The code has no platform-specific parts besides the OS random source.

## Provenance statements (toward preview.10, SPEC §7.4)
Signed records that say who did what, for AI agents and for published content. Not wired into any product yet.

**AI tool calls** — the tool router (not the model) signs each call; each statement links to the previous one:
```ts
let prev = uv.GENESIS;
const log: Buffer[] = [];
for (const [seq, call] of calls.entries()) {
  const s = uv.signToolCall(routerKey, uv.toolCall('uv-agent/support', sessionId, BigInt(seq), call.tool,
    call.input, call.output, BigInt(Date.now()), prev));
  log.push(s);
  prev = uv.link(s);
}
uv.verifyToolCall(routerKey.publicKey, log[0], input0, output0); // throws AUTH if input/output differ
uv.verifyToolCallChain(routerKey.publicKey, log);                  // throws DECODE on a gap, reorder or splice
```
**Media / site manifests** — sign what you publish; anyone with the public key can check the bytes they received:
```ts
const m = uv.signMedia(publisherKey, uv.mediaManifest('text/html', html, 'United Valuta', BigInt(Date.now()), assertionsJson));
uv.verifyMedia(publisherKey.publicKey, m, htmlAsReceived); // throws AUTH if one byte differs
```
Contexts `uvpq-provenance/tool-call` and `uvpq-provenance/media` are reserved: `sign` / `verify` refuse them, so a
key that also signs tokens cannot be tricked into producing a provenance statement. A statement proves which key
signed; it does not prove the content is true. Rust: `uvpq::provenance`; C: `uvpq_provenance_*`.

## Many signatures in one call (toward preview.10)
For consensus votes or multi-party approvals: one (context, message), many signers.
```ts
const ok: boolean[] = uv.verifyMany('uvn/vote/<chain-id>', voteBytes, votes.map((v) => [v.publicKey, v.signature]));
```
One boolean per item; a malformed signature or a signature by someone else is `false`; only a reserved context
throws. `verifyMany` does not count signers; for a k-of-n decision use the quorum check below. Rust `uvpq::objects::verify_many`
(parallel across cores), C `uvpq_verify_many` (framed lists, one byte per item), Dart `uv.verifyMany`, JVM `UvPq.verifyMany`, WASM
`uv.verifyMany`.

**k-of-n quorum** (for example 2 of 3 officers approve a treasury policy):
```ts
const counted = uv.verifyQuorum(officerKeys, 2, 'app/treasury-policy', policyBytes, signatures); // throws AUTH below 2
```
Counts distinct listed signers with a valid signature under exactly this context and message; the same signer twice,
an outsider, another message or another context does not count, and garbage is skipped. `k` must be 1..n and a key
may be listed once. Rust `uvpq::objects::verify_quorum` (same rule as the release root quorum).

**Session heads** (agent tool-call logs): the `prev` chain catches a gap, reorder or splice inside a log, not a log cut
off at the end. Sign a head when the session grows or ends and verify against it:
```ts
const head = uv.signSessionHead(routerKey, uv.sessionHeadFor(log, agent, session, BigInt(Date.now()), /* closed */ true));
uv.verifyToolCallChainWithHead(routerKey.publicKey, log, head); // throws DECODE if the log is shorter or longer
```
`verifyToolCallChainWithHead` checks the log against the head it is given; an older head with a log cut off to
match it still passes. To refuse that, keep a `SessionHeadState` per session and use
`uv.verifyToolCallLogOrdered(key, log, head, state)`: it refuses an older head (`rollback:`), a different head with
the same count (`equivocation:`), another session (`session:`) and anything but the same head after a closed one
(`closed:`). Store the returned state. Rust `provenance::verify_tool_call_log_ordered`.

## Release and update signing (preview.8, root quorum and native verifier preview.9)

Every UV release (apps, desktop builds, the browser, the CLI, UV-PQ itself) can carry a UV-PQ signed
manifest. It is an extra, independent layer: platform signing (Android APK/AAB for Google Play, Windows
Authenticode, Apple notarisation) stays as the platform requires.

```
root set       {version, k, roots: [0x0104 SLH-DSA-SHA2-256s + Ed25519]}   pinned in every verifier; 2-of-3 recommended
  └ release-key statement (uv-release-key/1)    signed separately by >= k distinct roots, context "uv-release/release-key";
                                                proof of possession by the release key, context "uv-release/release-key-pop"
release key    0x0102 ML-DSA-87 + Ed25519       signs manifests, context "uv-release/manifest"
               (reserve: 0x0104 SLH-DSA-256s + Ed25519, certified by the roots after 0x0102 is revoked)
  └ release.json + release.json.uvpqsig         detached signature
```

No single person can certify a release key: the roots are independent keys held by different custodians (not a
split key), and a statement counts only when at least `k` DISTINCT roots of the pinned set signed the same
statement bytes under the fixed context. Duplicate signatures, roots outside the set and other contexts do not
count. Changing the root set needs `k` roots of the OLD set signing the new set (context `uv-release/root-set`),
and the version must go up by exactly 1. A `k = 1, n = 1` set still works, for LAB only.

`release.json` is canonical JSON with this fixed key order and no whitespace:
`product, version, channel, files[{path, size, sha256, sha3_512}], createdAt, sequence`. Files are sorted by
path (relative, `/`-separated, ASCII, no `.`/`..`, unique even case-insensitively). `sequence` is a positive
integer that must grow per product and channel. The root set (`{"format":"uv-release-rootset/1","version",
"k","roots"}`, roots as sorted lowercase hex) and the release-key statement are canonical JSON too. Verifiers refuse
any of them whose bytes are not exactly the canonical form (duplicate keys, other key order, extra fields,
whitespace, escapes, `1.0` / `1e0` / leading zeros).

```
cd uv-pq/ts
# each custodian, offline (secret keys only as Argon2id-protected .uvpqkey files, refused inside a git work tree)
node tools/release-sign.ts keygen --role root --out /media/offline/root-a --passphrase-file /media/offline/root-a.pass
# once: the pinned root set, from the three public keys
node tools/release-sign.ts rootset --version 1 --k 2 --root root-a.pk --root root-b.pk --root root-c.pk --out roots.json
# release-key holder: statement + proof of possession; then two custodians co-sign copies; then merge
node tools/release-sign.ts keygen  --role release --out /media/offline/release --passphrase-file /media/offline/release.pass
node tools/release-sign.ts certify --release-key /media/offline/release.uvpqkey --passphrase-file /media/offline/release.pass --out req.uvpqrk
node tools/release-sign.ts certify --in req.uvpqrk --root-key /media/offline/root-a.uvpqkey --root-passphrase-file /media/offline/root-a.pass --out by-a.uvpqrk
node tools/release-sign.ts certify --in req.uvpqrk --root-key /media/offline/root-b.uvpqkey --root-passphrase-file /media/offline/root-b.pass --out by-b.uvpqrk
node tools/release-sign.ts merge --in by-a.uvpqrk --in by-b.uvpqrk --out release-key.uvpqrk
node tools/release-sign.ts sign --key /media/offline/release.uvpqkey --passphrase-file /media/offline/release.pass \
  --roots roots.json --cert release-key.uvpqrk --product uv-browser --version 1.4.0 --channel stable --sequence 14 \
  --dir dist/ --out release.json
# changing the root set: new set (version 2), co-signed by k roots of the CURRENT set
node tools/release-sign.ts rootset-update --set roots-v2.json --out roots-v2.uvpqrs   # then certify --in ... + merge
# on the client / updater (Node)
node tools/release-sign.ts verify --roots roots.json [--root-update roots-v2.uvpqrs] --cert release-key.uvpqrk \
  --manifest release.json --dir dist/ --state ~/.uv/release-state.json --product uv-browser --channel stable \
  --revocation ~/.uv/suite-revocation.json   # or: --revocation none (no revocation accepted)   [--max-age-days 90]
# on the client / updater without Node: same arguments, same exit codes, same state file
cargo run --release --example release_verify -- verify --roots roots.json ...
```

Native verifier (preview.9): `uvpq::release::verify_release` in Rust, the example `release_verify` with the
arguments above, and the C ABI `uvpq_release_verify` (`uvpq.h`, exit codes as `UVPQ_RELEASE_*`) for the Dart, JVM,
Swift and C/C++ updaters. It verifies exactly what the TS tool verifies, in the same order, including the accepted
suite revocation (C ABI argument `revocation`, NULL/0 = none), and writes a
byte-identical state file. CI job `release` makes the keys and objects with the TS tool and requires both verifiers
to return the expected code in every case. Signing stays in the TS tool.

`verify` checks, in this order: the root set and any root-set updates, the release-key statement (quorum and proof
of possession), the manifest signature over the raw bytes, canonical form, product/channel, freshness, the state
file (anti-rollback), then every file's size, SHA-256 and SHA3-512. Only when everything passed does the state
advance. Exit codes:

| Code | Meaning |
|---|---|
| 0 | OK; state advanced |
| 1 | usage, unreadable input, corrupt or unwritable state file (fails closed, never treated as empty) |
| 2 | manifest not canonical or invalid |
| 3 | chain refused: root set, root-set update or release-key statement malformed or not canonical, an update that does not raise the version by exactly 1, no valid proof of possession, wrong suites |
| 4 | manifest signature invalid (tampered manifest/signature, uncertified key, wrong context) |
| 5 | a listed file is missing, not a regular file, or differs in size or hash |
| 6 | rollback: sequence lower than the last one seen for this product/channel |
| 7 | replay: same sequence, different manifest |
| 8 | not newer: this exact manifest was already accepted (no update, possible freeze) |
| 9 | product or channel is not what the caller expects |
| 10 | stale: older than `--max-age-days`, or dated more than one day in the future |
| 11 | release-key statement older than the newest one already seen (replay of a replaced key), or a root set older than the newest one already seen |
| 12 | root quorum not met: fewer than `k` distinct pinned roots validly signed the release-key statement or the root-set update |

Notes:
- Replace a release key by certifying a new one with `--previous old-release.pk` (and `--reason compromise` if it
  leaked). Clients that have seen the newer statement refuse the old one (exit 11); clients that have not cannot
  know, so ship the new statement with the next release quickly. Ship root-set updates with every release after a
  change; clients that have seen set N refuse anything verified under an older set.
- A missing state file is "nothing seen yet". Ship the installed release's sequence as the initial state. State files
  from preview.8 (without `rootSetVersion`) are read as root-set version 0.
- The state also pins `rootSetSha256`, the SHA-256 of the canonical root set seen at `rootSetVersion`. A different
  set under the same version (two sets signed by the same old quorum) is refused as a fork (exit 11). State files
  without the field adopt the digest of the next accepted set.
- Install exactly the bytes you verified (verify in a private directory, then move), so files cannot change in between.
- Roots never come online: each custodian keeps one root on offline media. Who holds which root is a maintainer decision.
  CI never holds a signing key; its tests generate throwaway keys.
- Sizes: manifest signature 4,739 bytes; root set with three roots 718 bytes; release-key statement with two root
  signatures about 70 kB (each SLH-DSA-256s root signature is 29.9 kB); manifest about 110 bytes plus about 240 bytes
  and the path length per file.
- Breaking change from preview.8: the single-root `.uvpqrot` statement and `--root root.pk` are replaced by the root
  set and `.uvpqrk` statements. There were no production release keys yet.

## Streaming files and backups (preview.7)

For data that does not fit in memory (backups, archives, large objects) use the streaming API. It
writes the same v2 envelope as `seal` (SPEC §6.2), with memory bounded by about two 64 KiB chunks.

```ts
import { sealFile, openFile } from '@united-valuta/uvpq';
await sealFile('mail.tar', 'mail.tar.uvpq', { context: 'uv-mail/backup', recipients: [offlinePk, drPk] });
await openFile('mail.tar.uvpq', 'mail.tar', { context: 'uv-mail/backup', keys: [offlineSk] });
```

```rust
uvpq::seal_stream(File::open("mail.tar")?, BufWriter::new(out), &SealOptions { context: "uv-mail/backup", recipients: &rec, signer: None })?;
uvpq::open_stream(File::open("mail.tar.uvpq")?, BufWriter::new(tmp), &open_options)?; // then rename tmp
```

- `openStream` / `open_stream` release each chunk after it authenticates. Use the output only if the
  call finished without error (`openFile` and the Rust example `stream` write to a temporary file and
  rename on success). Truncated, reordered or extended input is refused.
- Streaming is v2 and unsigned only. If you need to know who made an archive, sign its digest separately.
- Command line: `node ts/tools/uvpq-file.ts keygen|seal|open|kids` (same flags as
  `cargo run --release --example stream`).

## Raw KEM (for protocols, preview.6)

Use the envelope API for data. Use the raw KEM only when you build a protocol that needs the KEM itself, such as a
messaging handshake:

```dart
final bob = uv.kemGenerateRaw(KemSuite.xWing);            // bob.secret = 32-byte seed, store it protected
final e = uv.kemEncapsulate(KemSuite.xWing, bob.public);   // e.ciphertext to Bob, e.sharedSecret into your KDF
final ss = uv.kemDecapsulate(KemSuite.xWing, bob.secret, e.ciphertext);
```

- Keys are raw bytes, not UV-PQ objects. Bind the suite id and both public keys into your key schedule.
- A modified ML-KEM or FrodoKEM ciphertext of the right length does not fail (implicit rejection): it yields a
  pseudorandom secret. A classical part that is not a valid public element (for example an invalid P-384 point or
  a low-order X25519 share) fails with an error instead. Authenticate what you derive (for example with a MAC or
  AEAD) before trusting it, and report every failure to your peer the same way: one error, the same timing, no
  reason. A protocol that answers "bad point" differently from "bad MAC" gives an attacker an oracle. The
  envelope API already does this: every stanza that fails to decapsulate or unwrap ends in the same `NO_KEY`.
- Wipe seeds and shared secrets after use.
