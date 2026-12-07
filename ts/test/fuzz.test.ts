import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fuzz } from './fuzz.ts';

test('fuzz smoke: 150 mutations per decoder, only UvPqError, no forgery', () => {
  const r = fuzz(150);
  assert.deepEqual([...new Set(r.failures)], []);
});
