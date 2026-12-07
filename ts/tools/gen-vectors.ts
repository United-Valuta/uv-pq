// Generates the UV-PQ v1 interoperability vectors (vectors/uvpq-v1-vectors.json).
// Keys are derived from fixed seeds so every implementation can rebuild them;
// envelopes and signatures are randomized objects that every implementation
// must OPEN / VERIFY to the stated result. Run once per wire-format change only:
// the committed file is the freeze of the v1 format.
import { writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { shake256 } from '../src/primitives.ts';
import { sigKeyPairFromSecret } from '../src/sig.ts';
import { keyId } from '../src/objects.ts';

const seed = (label: string, n: number) => shake256(Buffer.from(`UVPQ-v1-test-vector\0${label}`), n);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

function kemKey(label: string): uv.SecretKey {
  const kp = uv.xwingKeyPairDerand(seed(label, 32));
  const publicKey = { kind: uv.Kind.KemPublicKey, suite: uv.KemSuite.XWING, key: kp.publicKey, kid: keyId(uv.Kind.KemPublicKey, uv.KemSuite.XWING, kp.publicKey) };
  return { kind: uv.Kind.KemSecretKey, suite: uv.KemSuite.XWING, key: kp.secretKey, publicKey };
}
function mldsaKey(label: string, suite: number): uv.SecretKey {
  const kp = sigKeyPairFromSecret(suite, Buffer.concat([seed(`${label}/pq`, 32), seed(`${label}/ed`, 32)]));
  const publicKey = { kind: uv.Kind.SigPublicKey, suite, key: kp.publicKey, kid: keyId(uv.Kind.SigPublicKey, suite, kp.publicKey) };
  return { kind: uv.Kind.SigSecretKey, suite, key: kp.secretKey, publicKey };
}

const alice = kemKey('alice-kem');
const bob = kemKey('bob-kem');
const signer = mldsaKey('signer', uv.SigSuite.MLDSA65_ED25519);
const signer87 = mldsaKey('signer87', uv.SigSuite.MLDSA87_ED25519);
const msg = Buffer.from('United Valuta PQ v1 test vector message');
const big = seed('big-plaintext', 65536 + 1000);

const vectors = {
  spec: 'UV-PQ v1',
  note: 'Keys rebuild from the stated seeds (SHAKE256 of "UVPQ-v1-test-vector\\0"||label). Objects must decode/verify/open exactly as stated.',
  keys: {
    alice_kem: { secret_object: hex(uv.encodeSecretKey(alice)), public_object: hex(uv.encodePublicKey(alice.publicKey)), kid: hex(alice.publicKey.kid) },
    bob_kem: { secret_object: hex(uv.encodeSecretKey(bob)), public_object: hex(uv.encodePublicKey(bob.publicKey)), kid: hex(bob.publicKey.kid) },
    signer_mldsa65_ed25519: { secret_object: hex(uv.encodeSecretKey(signer)), public_object: hex(uv.encodePublicKey(signer.publicKey)), kid: hex(signer.publicKey.kid) },
    signer_mldsa87_ed25519: { secret_object: hex(uv.encodeSecretKey(signer87)), public_object: hex(uv.encodePublicKey(signer87.publicKey)), kid: hex(signer87.publicKey.kid) },
  },
  signatures: [
    { signer: 'signer_mldsa65_ed25519', context: 'uv-test/sig', message: hex(msg), object: hex(uv.sign(signer, 'uv-test/sig', msg)), expect: true },
    { signer: 'signer_mldsa87_ed25519', context: 'uv-test/sig', message: hex(msg), object: hex(uv.sign(signer87, 'uv-test/sig', msg)), expect: true },
  ] as { signer: string; context: string; message: string; object: string; expect: boolean; verify_context?: string }[],
  envelopes: [
    { name: 'single-recipient', context: 'uv-test/envelope', open_with: 'alice_kem', plaintext: hex(msg), object: hex(uv.seal(msg, { context: 'uv-test/envelope', recipients: [alice.publicKey], version: 1 })) },
    { name: 'empty-plaintext', context: 'uv-test/envelope', open_with: 'alice_kem', plaintext: '', object: hex(uv.seal(Buffer.alloc(0), { context: 'uv-test/envelope', recipients: [alice.publicKey], version: 1 })) },
    { name: 'two-recipients-two-chunks', context: 'uv-test/file', open_with: 'bob_kem', plaintext: hex(big), object: hex(uv.seal(big, { context: 'uv-test/file', recipients: [alice.publicKey, bob.publicKey], version: 1 })) },
    { name: 'signed', context: 'uv-test/message', open_with: 'alice_kem', signer: 'signer_mldsa65_ed25519', plaintext: hex(msg), object: hex(uv.seal(msg, { context: 'uv-test/message', recipients: [alice.publicKey], signer, version: 1 })) },
  ] as Record<string, string>[],
};
// Negative signature vector: valid object, verified under another context.
vectors.signatures.push({ ...vectors.signatures[0], verify_context: 'uv-test/other', expect: false });

const out = new URL('../../vectors/uvpq-v1-vectors.json', import.meta.url);
writeFileSync(out, JSON.stringify(vectors, null, 1) + '\n');
console.log('wrote', out.pathname);
