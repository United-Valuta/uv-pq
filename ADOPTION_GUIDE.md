# Moving your company to post-quantum cryptography with UV-PQ

Status 2026-12-09. UV-PQ is free (Apache-2.0 OR MIT), built on NIST FIPS 203/204/205, hybrid by default and not yet
externally audited. This guide is the order of work we recommend, with the tool or document for each step. It is
the same order United Valuta follows for its own products.

## Why now, and why in this order

* **Harvest now, decrypt later.** Traffic and stored data encrypted today with only classical key exchange (ECDH,
  RSA) can be recorded now and decrypted once a large enough quantum computer exists. Confidentiality with a long
  lifetime is the first thing to move.
* **Signatures can wait a little, but not their roots.** A forged signature needs the quantum computer at the
  time of forging. Long-lived roots (release keys, identity roots, documents that must stay verifiable for years)
  still need to move early, because replacing a root takes years.
* **Dates.** NIST IR 8547 (final, 2026-10-27): quantum-vulnerable public-key cryptography is deprecated after 2030
  and disallowed under NIST standards after 2035; hybrids are accommodated. France's ANSSI expects sensitive systems
  to be migrated by the end of 2030 and makes hybrid mandatory in its regulated scope. Sources and other agencies:
  an internal research note of 2026-12-09. Your sector or country may set its own dates.

## Step 0: know what you have (1–2 days)

```
node ts/tools/cbom.ts ./your-repo --tls www.example.com --tls api.example.com --summary --out cbom.json
```
A CycloneDX Cryptography Bill of Materials of your source tree and endpoints, each finding with a migration
urgency. It is static and heuristic: it reads, never changes anything, never opens `.env` files or keystores,
and records only the type of a PEM block, never its body. Add what it cannot see: HSM/KMS keys, vendor
products, partners' endpoints.

## Step 1: connections (hybrid TLS) — biggest gain, no application code

`TLS_INTEGRATION.md`. Turn on `X25519MLKEM768` at every TLS terminator (edge, load balancer, reverse proxy,
service mesh), `prefer` mode on public endpoints, `require` on links you control at both ends. Check each with
`ts/tools/uvpq-tls-check.ts`. Certificates stay classical for now.

## Step 2: data at rest with a long lifetime

Backups, archives, document stores, mail stores, exported data: seal with the `LONG_LIVED` profile
(ML-KEM-1024 + P-384, category 5) using `seal` / `sealStream` / `sealFile`. Keep the UV-PQ secret keys under your
KMS (`KMS_INTEGRATION.md`). Already symmetric-encrypted data (AES-256) does not need re-encryption for quantum
reasons; the keys that protect those AES keys do, if they are RSA or ECDH.

## Step 3: signatures that must last

Release and update signing (k-of-n roots, `DEVELOPER_GUIDE.md` "Release and update signing"), document and
contract signatures, identity keys: hybrid ML-DSA + Ed25519, with an SLH-DSA (hash-based) root for the longest
lived keys. If partners need a standard format, `compositeSign` / `compositeVerify` produce RFC 10073 composite
ML-DSA signatures. Tokens (JWT/JOSE): standard libraries cannot verify UV-PQ signatures yet; run both side by side
(classical for existing verifiers, UV-PQ for upgraded ones) until your verifiers are updated.

## Step 4: application messages and sessions

End-to-end encrypted messages, API payload encryption, device-to-backend secrets: `INTERACTIVE` profile (X-Wing,
ML-DSA-65 + Ed25519). Integration per language: `docs/INTEGRATE.md`.

## Step 5: make the next switch cheap

`CRYPTO_AGILITY_RUNBOOK.md`: keyring, signed rotation statements, rewrap without re-encrypting payloads,
policy narrowing, and the planned move to pure post-quantum (`PURE_PQ`, CNSA 2.0 end state) when you decide to.
Record which suite and profile each system uses (the CBOM from step 0, repeated).

## Coexistence and compatibility

* Hybrid means the classical half still protects you if ML-KEM or ML-DSA (or their implementation) turns out to
  be weak, and the post-quantum half protects you against a quantum computer. You lose neither.
* UV-PQ objects have their own documented wire format (`SPEC.md`), identical across all UV-PQ languages. They are
  not CMS, JOSE or HPKE messages. The KEMs match the HPKE-PQ draft at the KEM layer (`ts/test/hpke-kem.test.ts`)
  and the composite signatures match RFC 10073; full standard-format envelopes are not implemented.
* Objects stay readable by later UV-PQ releases (`API_STABILITY.md`).

## Testing your rollout

| Check | How |
|---|---|
| Endpoints negotiate a hybrid group | `ts/tools/uvpq-tls-check.ts`, in your monitoring |
| Every language you use opens the others' objects | run each binding's tests against `vectors/` |
| Keys come back from your KMS | `kmsProtectSecretKey` checks once on creation; add a scheduled unprotect in staging |
| Downgrades are refused | open/verify with your narrowed policy (`CAT5_POLICY`, your own `Policy`) in tests |
| UV-PQ's own test status | the Assurance Lab report (`assurance-lab/README.md`) per commit |

## What UV-PQ does not do for you

No audit of your systems, no certification, no support contract or SLA, no publicly trusted PQ certificates, no
protection for data already exposed. UV-PQ is not yet externally audited; plan your own review for high-risk
uses. Security reports: `SECURITY.md`.
