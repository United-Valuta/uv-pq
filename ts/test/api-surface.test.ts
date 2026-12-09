// The public API may only change on purpose (API_STABILITY.md): the exported TypeScript names, the C ABI
// prototypes and the error codes are compared with the committed snapshot in ../api/.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import { cSurface, tsSurface } from '../tools/api-surface.ts';

const snap = (f: string) => readFileSync(new URL(`../../api/${f}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const diff = (a: string, b: string) => {
  const A = new Set(a.split('\n')), B = new Set(b.split('\n'));
  return { added: [...A].filter((x) => !B.has(x)), removed: [...B].filter((x) => !A.has(x)) };
};

test('TypeScript export surface matches api/ts-surface.txt', async () => {
  assert.deepEqual(diff(await tsSurface(), snap('ts-surface.txt')), { added: [], removed: [] }, 'API change: run `node tools/api-surface.ts --write` and add an API line to CHANGELOG.md');
});

test('C ABI prototypes match api/c-abi.txt', () => {
  assert.deepEqual(diff(cSurface(), snap('c-abi.txt')), { added: [], removed: [] }, 'C ABI change: run `node tools/api-surface.ts --write` and add an API line to CHANGELOG.md');
});

test('error codes are the documented stable set', () => {
  const doc = readFileSync(new URL('../../API_STABILITY.md', import.meta.url), 'utf8');
  const used = new Set<string>();
  for (const f of readdirSync(new URL('../src/', import.meta.url)).filter((n) => n.endsWith('.ts'))) {
    const s = readFileSync(new URL(`../src/${f}`, import.meta.url), 'latin1');
    for (const m of s.matchAll(/new UvPqError\('([A-Z_]+)'/g)) used.add(m[1]!);
  }
  for (const c of used) assert.ok(doc.includes('`' + c + '`'), `error code ${c} is thrown but not listed in API_STABILITY.md`);
});
