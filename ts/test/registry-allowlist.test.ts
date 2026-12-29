// Incident-lessons register, row "HAWK" (2026-12-29): only standardised or agency-recommended algorithms may enter the
// suite registry. AI-assisted cryptanalysis broke HAWK (then a NIST round-3 candidate) in July 2026. Broken or withdrawn
// schemes, and schemes whose standard is not final yet, must fail this test instead of slipping in with a new suite id.
// Adding a component here needs its standards reference in the same change, nothing else.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { registry } from '../tools/suite-registry.ts';

/** Each name component that may appear in a suite name, with the basis that allows it. */
const ALLOWED: Record<string, string> = {
  XWING: 'X-Wing combiner of ML-KEM-768 (FIPS 203) and X25519 (RFC 7748)',
  MLKEM1024: 'ML-KEM-1024, FIPS 203',
  P384: 'ECDH on P-384, SP 800-56A / FIPS 186-5',
  FRODO1344: 'FrodoKEM-1344, recommended by BSI TR-02102-1 and ANSSI (conservative second family; not a NIST standard)',
  MLDSA65: 'ML-DSA-65, FIPS 204',
  MLDSA87: 'ML-DSA-87, FIPS 204',
  SLHDSA128S: 'SLH-DSA-SHA2-128s, FIPS 205',
  SLHDSA256S: 'SLH-DSA-SHA2-256s, FIPS 205',
  ED25519: 'Ed25519, RFC 8032 / FIPS 186-5',
  AES256GCM: 'AES-256-GCM, SP 800-38D',
  STREAM64K: 'framing (64 KiB records), not an algorithm',
};

/** Never allowed, even if someone adds them above. Two different reasons, kept apart so no message claims a break. */
const BROKEN_OR_WITHDRAWN = ['HAWK', 'SIKE', 'SIDH', 'RAINBOW', 'GEMSS'];
/** Not broken: standards still in progress (FN-DSA / Falcon, FIPS 206 draft) and NIST round-3 additional signatures. */
const NOT_YET_STANDARDISED = ['FAEST', 'MAYO', 'MQOM', 'QRUOV', 'UOV', 'SDITH', 'SNOVA', 'SQISIGN', 'FALCON', 'FNDSA'];

function check(names: string[]): void {
  for (const name of names) {
    const m = /^UVPQ-(KEM|SIG|AEAD)-([A-Z0-9-]+)$/.exec(name);
    assert.ok(m, `suite name has the UVPQ-<ROLE>-<components> form: ${name}`);
    for (const part of m[2]!.split('-')) {
      const flat = part.replace(/[^A-Z]/g, '');
      const hit = (list: string[]) => list.find((d) => part.startsWith(d) || flat.startsWith(d));
      assert.equal(hit(BROKEN_OR_WITHDRAWN), undefined, `${name}: ${part} is broken or withdrawn`);
      assert.equal(hit(NOT_YET_STANDARDISED), undefined, `${name}: ${part} is not standardised yet (blocked until the standard is final)`);
      assert.ok(part in ALLOWED, `${name}: ${part} has no standards reference in ALLOWED`);
    }
  }
}

test('every suite in the registry is built only from allowlisted, standardised components', () => {
  const r = registry();
  check(r.suites.map((s) => s.name));
  // The file integrators pin is the same list (registry.test.ts checks it byte for byte; this keeps the gate on the file too).
  const file = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '..', '..', 'SUITE_REGISTRY.json'), 'utf8')) as { suites: { name: string }[] };
  check(file.suites.map((s) => s.name));
});

test('negative controls: a broken scheme, a not-yet-standardised one and an unknown component all fail, each with its own reason', () => {
  assert.throws(() => check(['UVPQ-SIG-HAWK256-ED25519']), /is broken or withdrawn/);
  assert.throws(() => check(['UVPQ-KEM-SIKE434-P384']), /is broken or withdrawn/);
  assert.throws(() => check(['UVPQ-SIG-MAYO2-ED25519']), /is not standardised yet/);
  assert.throws(() => check(['UVPQ-SIG-SQISIGN1-ED25519']), /is not standardised yet/);
  assert.throws(() => check(['UVPQ-SIG-FNDSA512-ED25519']), /is not standardised yet/);
  assert.throws(() => check(['UVPQ-KEM-NEWKEM768-P384']), /no standards reference/);
  assert.throws(() => check(['uvpq-kem-xwing']), /UVPQ-<ROLE>-<components> form/);
  assert.doesNotThrow(() => check(['UVPQ-KEM-MLKEM1024-P384']));
});

// ---- hybrid with different mathematics, and the highest level (Lab review of the HAWK row, 2026-12-29) ----------------
// Each component: its mathematical family and its NIST security category (classical parts: none, they are not PQ).
type Family = 'lattice' | 'lattice-lwe' | 'hash' | 'ecc' | 'symmetric' | 'framing';
const COMPONENT: Record<string, { family: Family; category?: 1 | 3 | 5 }> = {
  XWING: { family: 'lattice', category: 3 }, // ML-KEM-768 inside; its X25519 half is counted below
  MLKEM1024: { family: 'lattice', category: 5 },
  FRODO1344: { family: 'lattice-lwe', category: 5 },
  MLDSA65: { family: 'lattice', category: 3 },
  MLDSA87: { family: 'lattice', category: 5 },
  SLHDSA128S: { family: 'hash', category: 1 },
  SLHDSA256S: { family: 'hash', category: 5 },
  P384: { family: 'ecc' },
  ED25519: { family: 'ecc' },
  AES256GCM: { family: 'symmetric' },
  STREAM64K: { family: 'framing' },
};
/** Classical halves built into a combiner name. */
const BUILT_IN_CLASSICAL: Record<string, Family> = { XWING: 'ecc' };

/** Deliberate exceptions to "highest level": below category 5, each with the reason it is allowed. */
const BELOW_CAT5_ALLOWED: Record<string, string> = {
  'UVPQ-KEM-XWING': 'X-Wing is the hybrid KEM of the IETF draft and the TLS X25519MLKEM768 line (ML-KEM-768); interoperability and size. Cat-5 alternative: UVPQ-KEM-MLKEM1024-P384',
  'UVPQ-SIG-MLDSA65-ED25519': 'ML-DSA-65 + Ed25519 is the composite pair of the IETF LAMPS composite signatures; signature size. Cat-5 alternative: UVPQ-SIG-MLDSA87-ED25519',
  'UVPQ-SIG-SLHDSA128S-ED25519': 'hash-based family (security rests on SHA-2 only), small parameter set for size. Cat-5 alternative: UVPQ-SIG-SLHDSA256S-ED25519',
};
/** Deliberate exceptions to "hybrid": pure-PQ suites, opt-in only (never in the default or eu-strict policy). */
const PURE_PQ_ALLOWED: Record<string, string> = {
  'UVPQ-KEM-MLKEM1024': 'CNSA 2.0 style pure ML-KEM-1024, opt-in policy cnsa2 only; changing the default is a decision for the maintainers',
  'UVPQ-SIG-MLDSA87': 'CNSA 2.0 style pure ML-DSA-87, opt-in policy cnsa2 only; changing the default is a decision for the maintainers',
};
const DEFAULT_POLICIES = ['default', 'eu-strict'];

type Suite = { name: string; role: string; policies: string[] };

function checkStrength(suites: Suite[]): void {
  for (const s of suites) {
    if (s.role === 'aead') continue;
    const parts = s.name.split('-').slice(2);
    const fams = new Set<Family>();
    const cats: number[] = [];
    for (const p of parts) {
      const c = COMPONENT[p];
      assert.ok(c, `${s.name}: ${p} has no family/category in COMPONENT`);
      fams.add(c.family);
      if (c.category) cats.push(c.category);
      if (BUILT_IN_CLASSICAL[p]) fams.add(BUILT_IN_CLASSICAL[p]!);
    }
    const pq = [...fams].filter((f) => f === 'lattice' || f === 'lattice-lwe' || f === 'hash');
    assert.ok(pq.length >= 1, `${s.name}: has no post-quantum component`);
    if (!fams.has('ecc')) {
      assert.ok(s.name in PURE_PQ_ALLOWED, `${s.name}: not hybrid (no classical part from a different family) and not in PURE_PQ_ALLOWED`);
      for (const p of DEFAULT_POLICIES) assert.ok(!s.policies.includes(p), `${s.name}: pure-PQ suite in policy ${p}; pure suites stay opt-in`);
    }
    const level = Math.min(...cats);
    if (level < 5) assert.ok(s.name in BELOW_CAT5_ALLOWED, `${s.name}: below category 5 (category ${level}) and not in BELOW_CAT5_ALLOWED`);
    if (s.policies.includes('cat5')) assert.equal(level, 5, `${s.name}: in policy cat5 but category ${level}`);
  }
}

test('every KEM/SIG suite is hybrid across different mathematics and at category 5, or a listed exception with its reason', () => {
  const file = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '..', '..', 'SUITE_REGISTRY.json'), 'utf8')) as { suites: Suite[] };
  checkStrength(file.suites);
  checkStrength(registry().suites as unknown as Suite[]);
  // every listed exception still exists, so the lists cannot quietly grow stale
  const names = new Set(file.suites.map((s) => s.name));
  for (const n of [...Object.keys(BELOW_CAT5_ALLOWED), ...Object.keys(PURE_PQ_ALLOWED)]) assert.ok(names.has(n), `exception ${n} is not in the registry`);
});

test('negative controls for hybrid and level', () => {
  const s = (name: string, policies: string[] = ['all']): Suite => ({ name, role: name.split('-')[1]!.toLowerCase(), policies });
  assert.throws(() => checkStrength([s('UVPQ-SIG-MLDSA65')]), /not hybrid/);
  assert.throws(() => checkStrength([s('UVPQ-KEM-MLKEM1024', ['default'])]), /pure-PQ suite in policy default/);
  assert.throws(() => checkStrength([s('UVPQ-SIG-SLHDSA128S-MLDSA65')]), /not hybrid/); // two PQ families, no classical one
  assert.throws(() => checkStrength([s('UVPQ-SIG-MLDSA65-P384')]), /below category 5/);
  assert.throws(() => checkStrength([s('UVPQ-SIG-MLDSA65-ED25519', ['cat5'])]), /in policy cat5/);
  assert.throws(() => checkStrength([s('UVPQ-SIG-ED25519')]), /no post-quantum component/);
  assert.doesNotThrow(() => checkStrength([s('UVPQ-SIG-MLDSA87-ED25519', ['default', 'cat5'])]));
});
