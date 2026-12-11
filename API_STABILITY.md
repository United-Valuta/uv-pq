# UV-PQ API stability

Status 2026-12-09, version `0.1.0-preview.9`. UV-PQ is a preview: it is built on NIST FIPS 203/204/205 and is not
yet externally audited. This page says what a company can rely on today, what can still change, and how a change
is made visible.

## 1. What is fixed today

| Layer | Rule | Enforced by |
|---|---|---|
| **Wire format** (keys, envelopes, signatures, protected keys, rotation statements, streams) | An object written by any preview stays readable by every later release. A format change gets a new version byte or suite id; existing bytes never change meaning. | `vectors/*.json`, checked by TS, Rust, Dart, JVM, WASM, Python, Go and Swift tests |
| **Suite ids** (0x0001–0x0004 KEM, 0x0101–0x0105 SIG) | Never reused, never redefined. A retired suite keeps its id and is refused by policy, not reassigned. | `SPEC.md` §3, vectors |
| **Context strings and labels** | Never changed for an existing suite or object kind. | vectors, `formal/` |
| **Error codes** | The set below only grows. A code never changes meaning. | `ts/test/api-surface.test.ts` |
| **Default policy** | Only gets stricter between releases (a suite can leave the default, never silently enter it). Pure PQ is opt-in through `CNSA2_POLICY`. | `ts/test/pure-pq.test.ts`, `agility.test.ts` |

## 2. What can still change before 1.0

Function names, option names and the C ABI prototypes. Every such change is now deliberate and visible:

* `api/ts-surface.txt` (every TypeScript export) and `api/c-abi.txt` (every `uvpq_*` prototype in `uvpq.h`) are
  committed snapshots. `ts/test/api-surface.test.ts` fails when the code and the snapshot differ.
* A change updates the snapshot (`node tools/api-surface.ts --write` in `ts/`) **and** adds an `API:` line to
  `CHANGELOG.md` in the same commit, saying what changed and how to migrate.
* Removals in a preview are announced in the CHANGELOG of the preview that removes them.

The Python, Go and Swift bindings, the Dart and JVM bindings and the WASM build follow the C ABI; their own names
follow their language's conventions and are documented in `bindings/README.md`.

## 3. After 1.0 (proposed; the 1.0 date is not set)

* Semantic versioning per package. Breaking API changes only in a major version.
* A deprecated function stays for at least one minor release, with the replacement named in its doc comment and
  in the CHANGELOG.
* The wire-format rules of §1 stay as they are: a major version of the API does not make old objects unreadable.

## 4. Error codes

Treat every error as "reject". Never retry with a weaker policy.

| Code | Meaning |
|---|---|
| `DECODE` | malformed input (length, framing, trailing bytes, non-canonical encoding) |
| `ENCODE` | invalid input to an encoder (e.g. a rotation that ends before it starts, a field too long) |
| `VERSION` | unknown or refused format version |
| `SUITE` | unknown suite id |
| `POLICY` | known suite refused by the caller's policy (downgrade protection) |
| `CONTEXT` | empty, too long or reserved context string |
| `NO_KEY` | none of the supplied keys is a recipient / the key is not in the keyring |
| `AUTH` | authentication failed (AEAD tag, key commitment, wrong passphrase or KEK, modified object) |
| `TRUNCATED` | a stream ended before its final chunk |
| `UNSIGNED` | a signature was required and absent |
| `SIGNER_UNKNOWN` | signed by a key the caller did not supply |
| `BAD_SIGNATURE` | signature present and invalid |
| `KEY` | invalid key material, or a key store / hardware / KMS refused |
| `KEM` | invalid KEM ciphertext length or classical share (public data) |
| `BACKEND` | the cryptographic backend is missing a required algorithm (e.g. OpenSSL < 3.5) or failed its self-test |
| `TLS` | a TLS connection did not meet the UV-PQ TLS profile (`tls.ts`) |
