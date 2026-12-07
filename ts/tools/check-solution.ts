// Checks a claimed challenge solution against a target file. Anyone can run it.
//   node tools/check-solution.ts <target.json> c1 <flag-string>
//   node tools/check-solution.ts <target.json> c2|c3 <message-hex> <signature-object-hex>
//   node tools/check-solution.ts <target.json> c4 <envelope-hex>
import { readFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { sha3_256 } from '../src/primitives.ts';

const [file, which, a, b] = process.argv.slice(2);
const t = JSON.parse(readFileSync(file, 'utf8'));
const h = (s: string) => Buffer.from(s, 'hex');
let solved = false;
try {
  if (which === 'c1') {
    solved = sha3_256(Buffer.from(`UVPQ-challenge-${t.round}\0`), Buffer.from(a)).toString('hex') === t.c1_confidentiality.flag_commitment_sha3_256;
  } else if (which === 'c2' || which === 'c3') {
    const c = which === 'c2' ? t.c2_forgery_mldsa65_ed25519 : t.c3_forgery_slhdsa128s_ed25519;
    const pub = uv.decodePublicKey(h(c.public_key), uv.Kind.SigPublicKey);
    const fresh = !c.samples.some((s: { message: string }) => s.message === a);
    solved = fresh && uv.verify(pub, `uvpq-challenge/${which}`, h(a), h(b));
  } else if (which === 'c4') {
    const key = uv.decodeSecretKey(h(t.c4_integrity.recipient_secret_key), uv.Kind.KemSecretKey);
    const o = uv.open(h(a), { context: 'uvpq-challenge/c4', keys: [key] });
    solved = !o.plaintext.equals(h(t.c4_integrity.plaintext));
  } else {
    throw new Error('which must be c1|c2|c3|c4');
  }
} catch (e) {
  console.log('not solved:', (e as Error).message);
}
console.log(solved ? `SOLVED ${which} — please report via SECURITY.md` : `not solved (${which})`);
process.exit(solved ? 0 : 1);
