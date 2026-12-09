import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';

test('release metadata is consistent across npm, crates, pub and Maven', () => {
  const out = execFileSync(process.execPath, [new URL('../tools/check-release.ts', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')], { encoding: 'utf8' });
  assert.match(out, /release check ok/);
});
