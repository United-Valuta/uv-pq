// One-off: append envelope v2 (key-committing, SPEC §6.1) vectors to vectors/uvpq-v1-vectors.json
// without touching any existing object. Same keys, contexts and plaintexts as the v1 envelopes,
// names prefixed "v2-". Every implementation must open them to the stated plaintext.
import { readFileSync, writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { shake256 } from '../src/primitives.ts';

const file = new URL('../../vectors/uvpq-v1-vectors.json', import.meta.url);
const V = JSON.parse(readFileSync(file, 'utf8'));
if (V.envelopes.some((e: { name: string }) => e.name.startsWith('v2-'))) throw new Error('already present');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => Buffer.from(s, 'hex');
const kem = (n: string) => uv.decodeSecretKey(unhex(V.keys[n].secret_object), uv.Kind.KemSecretKey);
const sig = (n: string) => uv.decodeSecretKey(unhex(V.keys[n].secret_object), uv.Kind.SigSecretKey);
const [alice, bob, carol] = [kem('alice_kem'), kem('bob_kem'), kem('carol_kem')];
const signer = sig('signer_mldsa65_ed25519');
const msg = Buffer.from('United Valuta PQ v1 test vector message');
const big = shake256(Buffer.from('UVPQ-v1-test-vector\0big-plaintext'), 65536 + 1000);
const add = (name: string, context: string, openWith: string, pt: Buffer, recipients: uv.PublicKey[], s?: uv.SecretKey) => {
  const object = uv.seal(pt, { context, recipients, signer: s });
  if (object[4] !== 2) throw new Error('expected v2');
  V.envelopes.push({ name, context, open_with: openWith, ...(s ? { signer: 'signer_mldsa65_ed25519' } : {}), plaintext: hex(pt), object: hex(object) });
};
add('v2-single-recipient', 'uv-test/envelope', 'alice_kem', msg, [alice.publicKey]);
add('v2-empty-plaintext', 'uv-test/envelope', 'alice_kem', Buffer.alloc(0), [alice.publicKey]);
add('v2-two-recipients-two-chunks', 'uv-test/file', 'bob_kem', big, [alice.publicKey, bob.publicKey]);
add('v2-signed', 'uv-test/message', 'alice_kem', msg, [alice.publicKey], signer);
add('v2-long-lived-mlkem1024-p384', 'uv-test/backup', 'carol_kem', msg, [carol.publicKey]);
add('v2-mixed-suites-signed', 'uv-test/message', 'carol_kem', msg, [alice.publicKey, carol.publicKey], signer);
V.note = 'Keys rebuild from the stated seeds (SHAKE256 of "UVPQ-v1-test-vector\0"||label). Objects must decode/verify/open exactly as stated. Envelopes named "v2-*" use envelope format version 2 (key-committing, SPEC §6.1); the others are version 1.';
writeFileSync(file, JSON.stringify(V, null, 1) + '\n');
console.log('appended 6 v2 envelopes');
