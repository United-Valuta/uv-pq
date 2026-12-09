// Writes vectors/uvpq-pure-pq-vectors.json: pure PQ suites (KEM 0x0003 ML-KEM-1024, SIG 0x0105 ML-DSA-87),
// made by the TypeScript reference (OpenSSL 3.5) so other implementations can check key derivation from the
// seed, envelope opening and signature verification under the CNSA 2.0 policy. Throwaway test keys only.
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as uv from '../src/index.ts';

const kem = uv.generateKemKey(uv.KemSuite.MLKEM1024);
const sig = uv.generateSigKey(uv.SigSuite.MLDSA87);
const message = Buffer.from('UV-PQ pure PQ vector (CNSA 2.0 end state)');
const out = {
  description: 'UV-PQ pure PQ vectors (SPEC §3.2): KEM 0x0003 ML-KEM-1024 and SIG 0x0105 ML-DSA-87, no classical component. Made by the TS reference. Throwaway test keys.',
  kem_secret_object: uv.encodeSecretKey(kem).toString('hex'),
  kem_public_object: uv.encodePublicKey(kem.publicKey).toString('hex'),
  sig_secret_object: uv.encodeSecretKey(sig).toString('hex'),
  sig_public_object: uv.encodePublicKey(sig.publicKey).toString('hex'),
  context: 'uv-pure/vector',
  message: message.toString('hex'),
  signature: uv.sign(sig, 'uv-pure/vector', message).toString('hex'),
  envelope_signed: uv.seal(message, { context: 'uv-pure/vector', recipients: [kem.publicKey], signer: sig }).toString('hex'),
};
fs.writeFileSync(path.join(import.meta.dirname, '..', '..', 'vectors', 'uvpq-pure-pq-vectors.json'), JSON.stringify(out, null, 1) + '\n');
console.log('wrote uvpq-pure-pq-vectors.json');
