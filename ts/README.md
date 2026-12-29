# uvpq — United Valuta PQ (preview)

Hybrid post-quantum envelope encryption, signatures and key rotation for Node.js.
**Built on NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), always combined with
X25519, P-384 or Ed25519. Preview `0.1.0-preview.x`; not yet independently audited.** No primitive is
implemented here: everything runs on Node's OpenSSL 3.5. Zero runtime dependencies.

```
git clone https://github.com/United-Valuta/uv-pq.git
cd uv-pq/ts && npm ci && npm run build      # Node >= 24.7
```

```js
import { generateKemKey, generateSigKey, SigSuite, seal, open, sign, verify } from '@united-valuta/uvpq';

const alice = generateKemKey();                         // X-Wing (ML-KEM-768 + X25519)
// data at rest / backups: generateKemKeyForProfile(Profile.LONG_LIVED) -> MLKEM1024-P384 (ML-KEM-1024 + P-384)
const signer = generateSigKey(SigSuite.MLDSA65_ED25519); // ML-DSA-65 + Ed25519, both must verify
const env = seal(Buffer.from('hello'), { context: 'my-app/message', recipients: [alice.publicKey], signer });
const { plaintext } = open(env, { context: 'my-app/message', keys: [alice], signers: [signer.publicKey], requireSignature: true });
```

Also: multi-recipient envelopes with 64 KiB streaming chunks, `rewrap` (change recipients without
re-encrypting), passphrase/KEK-protected secret keys, signed key-rotation statements, strict suite policy
(downgrade refusal). Same wire format as the Rust core, Dart, Kotlin/Java and WebAssembly builds.

## CBOM scanner

`tools/cbom.ts` (in the repository, not in the npm package) builds a free Cryptography Bill of Materials
for a source tree, in CycloneDX 1.7 format:

```
node tools/cbom.ts <dir> [--tls host[:port] ...] [--out cbom.json] [--summary]
```

It finds algorithms, crypto libraries, TLS settings, certificates and key files in JS/TS, Rust, Go,
Java/Kotlin, Dart, Python, nginx/Apache/OpenSSL/HAProxy configs and PEM files. `--tls` adds a live
handshake check (the same logic as `tools/scan.ts`). Each asset gets a migration urgency
(CRITICAL / HIGH / MEDIUM / LOW / OK / UNKNOWN) based on NIST IR 8547. The scan is read-only and static.
It never opens `.env*`, `key.properties`, keystores or `UnitedValuta-Keys/`, and it records only the PEM
header type, never the key material. The result is triage input, not a compliance verdict. Design and
limitations: `research/K_cbom.md`.

- Specification, threat model, test vectors: https://github.com/United-Valuta/uv-pq
- Security reports: security@unitedvaluta.com (public challenge: `challenge/RULES.md` in the repo)
- Licence: Apache-2.0
