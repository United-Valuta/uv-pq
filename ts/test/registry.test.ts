// Block C: the machine-readable suite registry must match the code and SPEC.md §3, so integrators can pin ids from it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { registry } from '../tools/suite-registry.ts';

const root = path.join(import.meta.dirname, '..', '..');
test('SUITE_REGISTRY.json is current, ids are unique, and SPEC.md §3 lists exactly the same ids and names', () => {
  const r = registry();
  assert.equal(fs.readFileSync(path.join(root, 'SUITE_REGISTRY.json'), 'utf8'), JSON.stringify(r, null, 2) + '\n', 'run node tools/suite-registry.ts');
  assert.equal(new Set(r.suites.map((s) => s.id)).size, r.suites.length);
  const spec = fs.readFileSync(path.join(root, 'SPEC.md'), 'utf8');
  const sec = spec.slice(spec.indexOf('## 3. Algorithm suites'), spec.indexOf('### 3.0'));
  const rows = [...sec.matchAll(/^\| (KEM|SIG|AEAD) \| `(0x[0-9a-f]{4})` \| `([A-Z0-9-]+)` \|/gm)].map((m) => `${m[2]} ${m[1]!.toLowerCase()} ${m[3]}`);
  assert.ok(rows.length >= 10, 'SPEC table parsed');
  assert.deepEqual(rows.sort(), r.suites.map((s) => `${s.id} ${s.role} ${s.name}`).sort());
  assert.ok(r.suites.find((s) => s.id === '0x0101')!.policies.includes('default'));
});
