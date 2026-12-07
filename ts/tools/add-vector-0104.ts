// One-off: append suite 0x0104 (SLH-DSA-SHA2-256s + Ed25519) vectors to the v1 vector file
// without touching any existing object. The key is random (OpenSSL has no seeded SLH-DSA keygen);
// implementations must decode the secret object, re-derive the same public key and verify.
import { readFileSync, writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';

const file = new URL('../../vectors/uvpq-v1-vectors.json', import.meta.url);
const V = JSON.parse(readFileSync(file, 'utf8'));
if (V.keys.signer_slhdsa256s_ed25519) throw new Error('already present');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const k = uv.generateSigKey(uv.SigSuite.SLHDSA256S_ED25519);
const msg = Buffer.from('United Valuta PQ v1 test vector message');
V.keys.signer_slhdsa256s_ed25519 = { secret_object: hex(uv.encodeSecretKey(k)), public_object: hex(uv.encodePublicKey(k.publicKey)), kid: hex(k.publicKey.kid) };
const object = hex(uv.sign(k, 'uv-test/sig', msg));
V.signatures.push({ signer: 'signer_slhdsa256s_ed25519', context: 'uv-test/sig', message: hex(msg), object, expect: true });
V.signatures.push({ signer: 'signer_slhdsa256s_ed25519', context: 'uv-test/sig', message: hex(msg), object, expect: false, verify_context: 'uv-test/other' });
writeFileSync(file, JSON.stringify(V, null, 1) + '\n');
console.log('appended 0x0104 key + 2 signatures');
