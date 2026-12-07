// One-off: writes vectors/uvpq-keycommit-vectors.json, the cross-implementation fixture for
// attack-lab F-01. Each case is ONE envelope built by a malicious sender (different data keys for
// two recipients, one payload record valid under both payload keys). Keys come from
// vectors/uvpq-v1-vectors.json. Expected: v1 opens to two different plaintexts (legacy weakness,
// documented in SPEC §6); v2 opens for the committed recipient and fails with AUTH for the other.
import { readFileSync, writeFileSync } from 'node:fs';
import * as uv from '../src/index.ts';
import { equivocatingEnvelope } from '../test/keycommit-attack.ts';

const K = JSON.parse(readFileSync(new URL('../../vectors/uvpq-v1-vectors.json', import.meta.url), 'utf8')).keys;
const key = (n: string) => uv.decodeSecretKey(Buffer.from(K[n].secret_object, 'hex'), uv.Kind.KemSecretKey);
const hex = (b: Buffer) => b.toString('hex');
const A = '[to all] approve payout of 100 to Carol #';
const B = '[to all] approve payout of 9000 to Mallory #';
const cases = [];
for (const [version, other] of [[1, 'bob_kem'], [2, 'bob_kem'], [2, 'carol_kem']] as [1 | 2, string][]) {
  const ctx = 'uv-test/keycommit';
  const e = equivocatingEnvelope(version, ctx, key('alice_kem').publicKey, key(other).publicKey, A, B);
  cases.push({
    name: `f01-v${version}-alice-${other}`,
    context: ctx,
    object: hex(e.envelope),
    opens: [
      { key: 'alice_kem', plaintext: hex(e.plaintextA) },
      version === 1 ? { key: other, plaintext: hex(e.plaintextB) } : { key: other, error: 'AUTH' },
    ],
  });
}
const out = {
  spec: 'UV-PQ envelope v2 key commitment (SPEC §6.1), attack-lab F-01',
  note: 'Keys: vectors/uvpq-v1-vectors.json. Each object is one envelope from a malicious sender. "plaintext" = must open to exactly this; "error" = must fail with this code. v1 cases document the legacy (not key-committing) behaviour.',
  cases,
};
writeFileSync(new URL('../../vectors/uvpq-keycommit-vectors.json', import.meta.url), JSON.stringify(out, null, 1) + '\n');
console.log(`wrote ${cases.length} key-commitment cases`);
