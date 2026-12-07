# uvpq — United Valuta PQ (preview)

Hybrid post-quantum envelope encryption, signatures and key rotation for Node.js.
**Built on NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), always combined with
X25519/Ed25519. Preview `0.1.0-preview.x`; not yet independently audited.** No primitive is
implemented here: everything runs on Node's OpenSSL 3.5. Zero runtime dependencies.

```
npm install uvpq      # Node >= 24.7
```

```js
import { generateKemKey, generateSigKey, SigSuite, seal, open, sign, verify } from 'uvpq';

const alice = generateKemKey();                         // X-Wing (ML-KEM-768 + X25519)
const signer = generateSigKey(SigSuite.MLDSA65_ED25519); // ML-DSA-65 + Ed25519, both must verify
const env = seal(Buffer.from('hello'), { context: 'my-app/message', recipients: [alice.publicKey], signer });
const { plaintext } = open(env, { context: 'my-app/message', keys: [alice], signers: [signer.publicKey], requireSignature: true });
```

Also: multi-recipient envelopes with 64 KiB streaming chunks, `rewrap` (change recipients without
re-encrypting), passphrase/KEK-protected secret keys, signed key-rotation statements, strict suite policy
(downgrade refusal). Same wire format as the Rust core, Dart, Kotlin/Java and WebAssembly builds.

- Specification, threat model, test vectors: https://github.com/United-Valuta/uv-pq
- Security reports: security@unitedvaluta.com (public challenge: `challenge/RULES.md` in the repo)
- Licence: Apache-2.0
