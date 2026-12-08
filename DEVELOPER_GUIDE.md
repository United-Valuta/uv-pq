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
  reads the same plaintext or gets an error. v1 envelopes still open (`opened.version` tells you which).
  Writing v1 (`seal(..., { version: 1 })`, Rust `seal_v1`) is **deprecated** and only for peers that
  cannot read v2 yet; `rewrap` keeps an envelope's version, so moving stored v1 data to v2 is open + seal.
  C ABI, WASM, Dart and JVM always write v2.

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

## 3. Rotate keys

```ts
const ring = new uv.Keyring();
ring.add(oldKey);           // active
ring.add(newKey);           // newKey active, oldKey -> decrypt-only
const moved = uv.rewrap(env, { using: ring.usable(uv.Kind.KemSecretKey), add: [newKey.publicKey], remove: [oldKey.publicKey.kid] });
// after every stored object is moved:
ring.retire(oldKey.publicKey.kid);
```
Publish the change with a signed statement:
`uv.issueRotation({ authority, oldKey, newKey, newSecret?, issuedAtMs, oldKeyNotAfterMs, reason })`
and check it with `uv.verifyRotation(statement, authorityPub)`.

## 4. Store secret keys

```ts
const blob = uv.protectSecretKey(key, { kek: kmsProvided32Bytes }, 'mail-server-2026');
const { key } = uv.unprotectSecretKey(blob, { kek }, uv.Kind.KemSecretKey);
// for people: { passphrase } (Argon2id, 64 MiB default)
```
Never put secret keys, KEKs or passphrases in source, logs, or environment files committed to git.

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
| Android / Kotlin / Java | `jvm/` (`com.unitedvaluta.pq.UvPq`) over `uvpq_ffi --features jni` | 37 checks on JDK 21 |
| Browser / Web Workers | `wasm/uvpq-wasm.mjs` + `uvpq_ffi.wasm` | 4 tests in Node incl. two-way interop with `ts/` |
| iOS / Swift, C, C++ | `rust/uvpq-ffi/include/uvpq.h` (staticlib) | C ABI shared with Dart; no Swift wrapper yet |

Every implementation must pass the vector files in `uv-pq/vectors/` (X-Wing, MLKEM1024-P384, liboqs cross-check, UV-PQ v1).
Android arm64, armv7 and x86_64 libraries are built with NDK 27; the arm64 and armv7 builds ran on a
Galaxy A54. iOS needs Xcode (macOS). The code has no platform-specific parts besides the OS random source.

## Release and update signing (preview.8)

Every UV release (apps, desktop builds, the browser, the CLI, UV-PQ itself) can carry a UV-PQ signed
manifest. It is an extra, independent layer: platform signing (Android APK/AAB for Google Play, Windows
Authenticode, Apple notarisation) stays as the platform requires.

```
offline root   0x0104 SLH-DSA-SHA2-256s + Ed25519      pinned in every verifier (the only pinned key)
  └ rotation statement (SPEC §8)                        root certifies the release key; the release key proves possession
release key    0x0102 ML-DSA-87 + Ed25519               signs manifests, context "uv-release/manifest"
  └ release.json + release.json.uvpqsig                 detached signature
```

`release.json` is canonical JSON with this fixed key order and no whitespace:
`product, version, channel, files[{path, size, sha256, sha3_512}], createdAt, sequence`. Files are sorted by
path (relative, `/`-separated, ASCII, no `.`/`..`, unique even case-insensitively). `sequence` is a positive
integer that must grow per product and channel. Verifiers refuse any manifest whose bytes are not exactly
the canonical form.

```
cd uv-pq/ts
# offline, on the signing machine (secret keys only as Argon2id-protected .uvpqkey files, refused inside a git work tree)
node tools/release-sign.ts keygen  --role root    --out /media/offline/root    --passphrase-file /media/offline/root.pass
node tools/release-sign.ts keygen  --role release --out /media/offline/release --passphrase-file /media/offline/release.pass
node tools/release-sign.ts certify --root-key /media/offline/root.uvpqkey --root-passphrase-file /media/offline/root.pass \
  --release-key /media/offline/release.uvpqkey --passphrase-file /media/offline/release.pass --out release-key.uvpqrot
node tools/release-sign.ts sign --key /media/offline/release.uvpqkey --passphrase-file /media/offline/release.pass \
  --root root.pk --cert release-key.uvpqrot --product uv-browser --version 1.4.0 --channel stable --sequence 14 \
  --dir dist/ --out release.json
# on the client / updater
node tools/release-sign.ts verify --root root.pk --cert release-key.uvpqrot --manifest release.json --dir dist/ \
  --state ~/.uv/release-state.json --product uv-browser --channel stable [--max-age-days 90]
```

`verify` checks, in this order: the root → release-key statement, the manifest signature over the raw bytes,
canonical form, product/channel, freshness, the state file (anti-rollback), then every file's size, SHA-256 and
SHA3-512. Only when everything passed does the state advance. Exit codes:

| Code | Meaning |
|---|---|
| 0 | OK; state advanced |
| 1 | usage, unreadable input, corrupt or unwritable state file (fails closed, never treated as empty) |
| 2 | manifest not canonical or invalid, or an object cannot be decoded |
| 3 | chain refused: wrong root, unsigned or wrongly signed statement, wrong suites |
| 4 | manifest signature invalid (tampered manifest/signature, uncertified key, wrong context) |
| 5 | a listed file is missing, not a regular file, or differs in size or hash |
| 6 | rollback: sequence lower than the last one seen for this product/channel |
| 7 | replay: same sequence, different manifest |
| 8 | not newer: this exact manifest was already accepted (no update, possible freeze) |
| 9 | product or channel is not what the caller expects |
| 10 | stale: older than `--max-age-days`, or dated more than one day in the future |
| 11 | release-key statement older than the newest one already seen (replay of a replaced key) |

Notes:
- Replace a release key by certifying a new one with `--previous old-release.pk` (and `--reason compromise` if it
  leaked). Clients that have seen the newer statement refuse the old one (exit 11); clients that have not cannot
  know, so ship the new statement with the next release quickly.
- A missing state file is "nothing seen yet". Ship the installed release's sequence as the initial state.
- Install exactly the bytes you verified (verify in a private directory, then move), so files cannot change in between.
- The root key never comes online: keep it on offline media; custody and threshold (e.g. 2-of-N) are a Founder
  decision. CI never holds a signing key; its tests generate throwaway keys.
- Sizes: signature 4,739 bytes; root → release-key statement 37,416 bytes (dominated by the 29,856-byte SLH-DSA-256s
  root signature); manifest about 110 bytes plus about 240 bytes and the path length per file.

## Streaming files and backups (preview.7)

For data that does not fit in memory (backups, archives, large objects) use the streaming API. It
writes the same v2 envelope as `seal` (SPEC §6.2), with memory bounded by about two 64 KiB chunks.

```ts
import { sealFile, openFile } from 'uvpq';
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
- Decapsulation never fails on a wrong ciphertext of the right length (implicit rejection): it returns a
  pseudorandom secret. Authenticate what you derive from it (for example with a MAC or AEAD) before trusting it.
- Wipe seeds and shared secrets after use.
