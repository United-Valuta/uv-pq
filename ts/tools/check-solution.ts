// Checks a claimed challenge solution against a target file. Anyone can run it.
//   node tools/check-solution.ts <target.json> c1 <flag-string>
//   node tools/check-solution.ts <target.json> c2|c3 <message-hex> <signature-object-hex> <handle>
//   node tools/check-solution.ts <target.json> c4 <envelope-hex>
import { readFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { sha3_256 } from '../src/primitives.ts';

const [file, which, a, b, handle] = process.argv.slice(2);
const t = JSON.parse(readFileSync(file, 'utf8'));
// Strict hex: even length, hex digits only, any case. Decoded bytes are what count.
const h = (s: string | undefined, what: string): Buffer => {
  if (typeof s !== 'string' || !/^(?:[0-9a-fA-F]{2})*$/.test(s)) throw new Error(`${what} is not valid hex`);
  return Buffer.from(s, 'hex');
};
let solved = false;
try {
  if (which === 'c1') {
    solved = sha3_256(Buffer.from(`UVPQ-challenge-${t.round}\0`), Buffer.from(a ?? '')).toString('hex') === t.c1_confidentiality.flag_commitment_sha3_256;
  } else if (which === 'c2' || which === 'c3') {
    const c = which === 'c2' ? t.c2_forgery_mldsa65_ed25519 : t.c3_forgery_slhdsa128s_ed25519;
    if (!handle || handle.trim().length < 3) throw new Error('give your handle (at least 3 characters) as the last argument');
    const msg = h(a, 'message');
    if (!msg.includes(Buffer.from(handle, 'utf8'))) throw new Error('the message must contain your handle');
    const fresh = !c.samples.some((s: { message: string }) => h(s.message, 'sample').equals(msg));
    if (!fresh) throw new Error('message equals a published sample');
    const pub = uv.decodePublicKey(h(c.public_key, 'public key'), uv.Kind.SigPublicKey);
    solved = uv.verify(pub, `uvpq-challenge/${which}`, msg, h(b, 'signature'));
  } else if (which === 'c4') {
    const c = t.c4_integrity;
    if (!c.signer_public_key) throw new Error('this target has the withdrawn unsigned C4 (erratum F-03); use the current target file');
    const key = uv.decodeSecretKey(h(c.recipient_secret_key, 'key'), uv.Kind.KemSecretKey);
    const signer = uv.decodePublicKey(h(c.signer_public_key, 'signer'), uv.Kind.SigPublicKey);
    const o = uv.open(h(a, 'envelope'), { context: 'uvpq-challenge/c4', keys: [key], signers: [signer], requireSignature: true });
    solved = o.signer !== undefined && o.signer.kid.equals(signer.kid) && !o.plaintext.equals(h(c.plaintext, 'plaintext'));
  } else {
    throw new Error('which must be c1|c2|c3|c4');
  }
} catch (e) {
  console.log('not solved:', (e as Error).message);
}
console.log(solved ? `SOLVED ${which} — please report via SECURITY.md` : `not solved (${which})`);
process.exit(solved ? 0 : 1);
