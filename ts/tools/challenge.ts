// Generates the public "Kraak ons / Break UV-PQ" challenge targets.
// Every secret (keys, flags) lives only in this process and is discarded:
// nobody — including United Valuta — can solve a target except by breaking UV-PQ.
// Solutions are checked against published commitments (SHA3-256).
//   node tools/challenge.ts <outDir> <round-label>
//   node tools/challenge.ts --replace-c4 <existing-target.json>   (erratum F-03, see challenge/RULES.md)
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as nc from 'node:crypto';
import * as uv from '../src/index.ts';
import { backendInfo, sha3_256 } from '../src/primitives.ts';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');

// C4 integrity: an envelope SIGNED by a key whose secret is discarded. The recipient key is
// published so anyone can open it; the goal is bytes that open() accepts as signed by
// `signer_public_key` (requireSignature) yet decrypt to a different plaintext.
// (The first round-1 C4 was unsigned, so sealing a fresh envelope to the published key
// "solved" it; found by our own attack lab, finding F-03.)
function makeC4() {
  const kem4 = uv.generateKemKey();
  const signer4 = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
  const pt4 = Buffer.from('UV-PQ integrity target: any other accepted plaintext wins');
  const env4 = uv.seal(pt4, { context: 'uvpq-challenge/c4', recipients: [kem4.publicKey], signer: signer4 });
  const c4 = {
    goal: 'Craft bytes that uv.open(..., {context: "uvpq-challenge/c4", keys:[recipient_secret_key], signers:[signer_public_key], requireSignature: true}) accepts and that decrypt to anything other than `plaintext`.',
    version: 2,
    recipient_secret_key: hex(uv.encodeSecretKey(kem4)),
    signer_public_key: hex(uv.encodePublicKey(signer4.publicKey)),
    context: 'uvpq-challenge/c4',
    envelope: hex(env4),
    plaintext: hex(pt4),
  };
  signer4.key.fill(0);
  return c4;
}

const args = process.argv.slice(2);
if (args[0] === '--replace-c4') {
  const file = args[1];
  const t = JSON.parse(readFileSync(file, 'utf8'));
  t.c4_integrity = makeC4();
  t.errata = [
    ...(t.errata ?? []),
    `${new Date().toISOString()}: C4 replaced by version 2 (signed envelope). Version 1 was trivially solvable (finding F-03). C1-C3 unchanged.`,
  ];
  writeFileSync(file, JSON.stringify(t, null, 1) + '\n');
  console.log('replaced c4 in', file);
  process.exit(0);
}

const [outDir, round] = args;
if (!outDir || !round) {
  console.error('usage: node tools/challenge.ts <outDir> <round-label> | --replace-c4 <target.json>');
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });
const commit = (b: Uint8Array) => hex(sha3_256(Buffer.from(`UVPQ-challenge-${round}\0`), b));

// C1 confidentiality: recover the flag inside an envelope.
const kem = uv.generateKemKey();
const flag1 = Buffer.from(`UVPQ{${nc.randomBytes(24).toString('base64url')}}`);
const env = uv.seal(flag1, { context: 'uvpq-challenge/c1', recipients: [kem.publicKey] });

// C2 forgery: produce any valid signature under the published key for a NEW message
// containing your handle (a forgery in the sense of EUF-CMA; sample signatures are given).
const signer = uv.generateSigKey(uv.SigSuite.MLDSA65_ED25519);
const samples = ['sample 1', 'sample 2', 'sample 3'].map((m) => ({ message: hex(Buffer.from(m)), signature: hex(uv.sign(signer, 'uvpq-challenge/c2', Buffer.from(m))) }));

// C3 root forgery: same for the long-lived root suite (SLH-DSA + Ed25519).
const root = uv.generateSigKey(uv.SigSuite.SLHDSA128S_ED25519);
const rootSample = { message: hex(Buffer.from('root sample')), signature: hex(uv.sign(root, 'uvpq-challenge/c3', Buffer.from('root sample'))) };

const target = {
  round,
  created: new Date().toISOString(),
  generator: { library: 'uv-pq ts reference', ...backendInfo() },
  note: 'All secret keys and flags were discarded after generation. See challenge/RULES.md.',
  c1_confidentiality: {
    goal: 'Recover the flag encrypted in `envelope`.',
    recipient_public_key: hex(uv.encodePublicKey(kem.publicKey)),
    context: 'uvpq-challenge/c1',
    envelope: hex(env),
    flag_commitment_sha3_256: commit(flag1),
  },
  c2_forgery_mldsa65_ed25519: {
    goal: 'Produce a UV-PQ signature object valid under `public_key` and context `uvpq-challenge/c2` for a new message that contains your handle.',
    public_key: hex(uv.encodePublicKey(signer.publicKey)),
    samples,
  },
  c3_forgery_slhdsa128s_ed25519: {
    goal: 'As C2, for the root suite, context `uvpq-challenge/c3`.',
    public_key: hex(uv.encodePublicKey(root.publicKey)),
    samples: [rootSample],
  },
  c4_integrity: makeC4(),
};
// Discard secrets (best effort in JS).
for (const b of [kem.key, signer.key, root.key, flag1]) b.fill(0);

const file = join(outDir, `uvpq-challenge-${round}.json`);
writeFileSync(file, JSON.stringify(target, null, 1) + '\n');
console.log('wrote', file);
