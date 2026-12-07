// One-off: append KEM suite 0x0002 (MLKEM1024-P384) vectors to the v1 vector file without
// touching any existing object. carol_kem rebuilds from a fixed seed (SHAKE256 of
// "UVPQ-v1-test-vector\0carol-kem"); envelopes are randomized objects every implementation
// must open to the stated plaintext.
import { readFileSync, writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { shake256 } from '../src/primitives.ts';

const file = new URL('../../vectors/uvpq-v1-vectors.json', import.meta.url);
const V = JSON.parse(readFileSync(file, 'utf8'));
if (V.keys.carol_kem) throw new Error('already present');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Buffer.from(s, 'hex');
const seed = (label: string, n: number) => shake256(Buffer.from(`UVPQ-v1-test-vector\0${label}`), n);

const carolObj = Buffer.concat([
  Buffer.from('UVPQ', 'ascii'), Buffer.from([1, uv.Kind.KemSecretKey, 0x00, 0x02, 0x00, 0x00, 0x00, 0x20]), seed('carol-kem', 32),
]);
const carol = uv.decodeSecretKey(carolObj, uv.Kind.KemSecretKey);
const alice = uv.decodeSecretKey(unhex(V.keys.alice_kem.secret_object), uv.Kind.KemSecretKey);
const signer = uv.decodeSecretKey(unhex(V.keys.signer_mldsa65_ed25519.secret_object), uv.Kind.SigSecretKey);
const msg = Buffer.from('United Valuta PQ v1 test vector message');
V.keys.carol_kem = { secret_object: hex(uv.encodeSecretKey(carol)), public_object: hex(uv.encodePublicKey(carol.publicKey)), kid: hex(carol.publicKey.kid) };
V.envelopes.push({ name: 'long-lived-mlkem1024-p384', context: 'uv-test/backup', open_with: 'carol_kem', plaintext: hex(msg),
  object: hex(uv.seal(msg, { context: 'uv-test/backup', recipients: [carol.publicKey] })) });
V.envelopes.push({ name: 'mixed-suites-signed', context: 'uv-test/message', open_with: 'carol_kem', signer: 'signer_mldsa65_ed25519', plaintext: hex(msg),
  object: hex(uv.seal(msg, { context: 'uv-test/message', recipients: [alice.publicKey, carol.publicKey], signer })) });
writeFileSync(file, JSON.stringify(V, null, 1) + '\n');
console.log('appended carol_kem (0x0002) + 2 envelopes');
