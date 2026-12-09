// The Assurance Lab report never upgrades missing evidence and never claims validation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MATRIX, report, reportHtml, reportJson, statusOf, type Run } from '../tools/assurance-report.ts';

const SHA = 'a'.repeat(40);
const run = (workflowName: string, conclusion: string | null, extra: Partial<Run> = {}): Run => ({
  workflowName, conclusion, status: 'completed', headSha: SHA, url: `https://example.invalid/${workflowName}`, createdAt: '2026-12-09T10:00:00Z', ...extra,
});

test('PASS only for a successful completed run at the same commit', () => {
  assert.equal(statusOf(run('ci', 'success'), SHA), 'PASS');
  assert.equal(statusOf(run('ci', 'success', { headSha: 'b'.repeat(40) }), SHA), 'NOT_RUN');
  assert.equal(statusOf(run('ci', null, { status: 'in_progress' }), SHA), 'NOT_RUN');
  assert.equal(statusOf(undefined, SHA), 'NOT_RUN');
  assert.equal(statusOf(run('acvp-demo', 'skipped'), SHA), 'NOT_CONFIGURED');
  assert.equal(statusOf(run('ci', 'failure'), SHA), 'FAIL');
  assert.equal(statusOf(run('ci', 'cancelled'), SHA), 'FAIL');
});

test('report rows and totals follow the evidence; no validation claim', () => {
  const md = report(
    [run('ci', 'success'), run('formal', 'failure'), run('acvp-demo', 'skipped'), run('kani', 'success', { headSha: 'c'.repeat(40) })],
    SHA,
    '2026-12-09',
  );
  assert.match(md, /\| Known answers, interop, fuzzing \| \*\*PASS\*\*/);
  assert.match(md, /\| Protocol proofs \| \*\*FAIL\*\*/);
  assert.match(md, /\| NIST ACVP demo server \| \*\*NOT_CONFIGURED\*\*/);
  assert.match(md, /\| Code proofs \| \*\*NOT_RUN\*\*/);
  assert.ok(md.includes(`PASS 1 · FAIL 1 · NOT_RUN ${MATRIX.length - 3} · NOT_CONFIGURED 1`));
  const withoutDisclaimer = md.replace('not a FIPS 140-3 or CAVP validation, not a certification', '');
  assert.doesNotMatch(withoutDisclaimer, /validated|certified|quantum-proof|unbreakable/i);
});

test('the newest run of a workflow wins', () => {
  const md = report([run('ci', 'failure', { createdAt: '2026-12-09T09:00:00Z' }), run('ci', 'success', { createdAt: '2026-12-09T11:00:00Z' })], SHA, '2026-12-09');
  assert.match(md, /\| Known answers, interop, fuzzing \| \*\*PASS\*\*/);
});

test('ACVP demo is NOT_CONFIGURED unless configured, even with a green run', () => {
  const green = [run('acvp-demo', 'success')];
  assert.match(report(green, SHA, '2026-12-09'), /\| NIST ACVP demo server \| \*\*NOT_CONFIGURED\*\*/);
  assert.match(report(green, SHA, '2026-12-09', new Set(['acvp-demo'])), /\| NIST ACVP demo server \| \*\*PASS\*\*/);
});

test('public page and report.json carry the same statuses, escape everything, and link only to GitHub', () => {
  const runs = [run('ci', 'success', { url: 'https://github.com/United-Valuta/uv-pq/actions/runs/1' }), run('formal', 'failure', { url: 'javascript:alert(1)' }), run('fuzz', 'success', { url: 'https://evil.example/x"><script>' })];
  const j = JSON.parse(reportJson(runs, SHA, '2026-12-09'));
  assert.equal(j.format, 'uvpq-assurance-report/1');
  assert.deepEqual(j.counts, { PASS: 2, FAIL: 1, NOT_RUN: MATRIX.length - 4, NOT_CONFIGURED: 1 });
  assert.equal(j.rows.find((r: { workflow: string }) => r.workflow === 'ci').status, 'PASS');
  const html = reportHtml(runs, SHA, '2026-12-09');
  assert.ok(html.includes('<a href="https://github.com/United-Valuta/uv-pq/actions/runs/1">ci</a>'));
  assert.doesNotMatch(html, /javascript:|<script|evil\.example/);
  assert.ok(html.includes("default-src 'none'"));
  assert.equal((html.match(/class="PASS"/g) ?? []).length, 2);
  const withoutDisclaimer = html.replace('not a FIPS 140-3 or CAVP validation, not a certification', '');
  assert.doesNotMatch(withoutDisclaimer, /validated|certified|quantum-proof|unbreakable/i);
});
