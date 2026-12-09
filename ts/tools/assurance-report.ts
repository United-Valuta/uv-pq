// UV-PQ Assurance Lab report (assurance-lab/README.md). Input: a JSON list of workflow runs at one commit, as
// produced by `gh run list --json` in publish/workflows/assurance-lab.yml (or a fixture in tests). Output: Markdown.
// Status words are fixed: PASS only for a successful completed run at the SAME commit; no such run is NOT_RUN; a
// skipped or neutral run is NOT_CONFIGURED; anything else is FAIL. Never "validated" or "certified".
import * as fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export type Run = { workflowName: string; conclusion: string | null; status: string; headSha: string; url: string; createdAt?: string };
export type Status = 'PASS' | 'FAIL' | 'NOT_RUN' | 'NOT_CONFIGURED';

/** The lab's test matrix: workflow name -> what it checks. Order is the report order. */
export const MATRIX: { workflow: string; area: string; checks: string }[] = [
  { workflow: 'conformance', area: 'Algorithm vectors', checks: 'NIST ACVP sample vectors (ML-KEM, ML-DSA, SLH-DSA), Wycheproof, IETF X-Wing vector' },
  { workflow: 'acvp-wrapper', area: 'ACVP module wrapper', checks: 'wrapper answers checked against the OpenSSL-made known answers; BoringSSL acvptool -regcap offline' },
  { workflow: 'acvp-demo', area: 'NIST ACVP demo server', checks: 'live vector sets from the free NIST ACVTS demo server (needs NIST demo credentials)' },
  { workflow: 'ci', area: 'Known answers, interop, fuzzing', checks: 'UV-PQ v1 vectors, power-on self-test KATs, TS/Rust/C/WASM/Dart/JVM interop, structure-aware fuzzing, dudect-style timing (informational)' },
  { workflow: 'bindings', area: 'Language bindings', checks: 'Python, Go and Swift (Linux) over the C ABI against the same UV-PQ v1, X-Wing and HPKE-PQ vectors' },
  { workflow: 'fuzz', area: 'Coverage fuzzing + full Wycheproof', checks: 'cargo-fuzz per API (envelope, signature, key decoders, protected keys, raw KEM), RustCrypto-vs-libcrux differential fuzzing, Wycheproof AES-256-GCM/HKDF/X25519/Ed25519/ECDH P-384' },
  { workflow: 'difftest-awslc', area: 'Second implementations', checks: 'RustCrypto and AWS-LC agree on ML-KEM-768/1024 and ML-DSA-65/87 in both directions (liboqs, Go, OpenSSL cross-checks run in conformance)' },
  { workflow: 'difftest-libcrux', area: 'Verified-arithmetic oracle', checks: 'byte-for-byte agreement with libcrux (hax/F*-verified ML-KEM/ML-DSA)' },
  { workflow: 'ct-valgrind', area: 'Constant time', checks: 'Valgrind taint check (ctgrind method): ML-KEM decaps, X25519, P-384, Ed25519, AES-GCM, HKDF; negative control' },
  { workflow: 'formal', area: 'Protocol proofs', checks: 'ProVerif models (envelope v2, key commitment, STREAM, rotation, rewrap, release k-of-n, provenance)' },
  { workflow: 'kani', area: 'Code proofs', checks: 'Kani bounded model checking: STREAM framing, KDF labels, stanza binding, X-Wing combiner, decoder' },
  { workflow: 'reproducible', area: 'Reproducible builds', checks: 'WASM, static library and .so bit-identical across two builders' },
  { workflow: 'supply-chain', area: 'Supply chain', checks: 'cargo-deny (RustSec), npm audit, OSV scan' },
];

export function statusOf(run: Run | undefined, sha: string): Status {
  if (!run || run.headSha !== sha || run.status !== 'completed') return 'NOT_RUN';
  if (run.conclusion === 'success') return 'PASS';
  if (run.conclusion === 'skipped' || run.conclusion === 'neutral') return 'NOT_CONFIGURED';
  return 'FAIL';
}

/** Workflows whose green run only counts when the caller says they are configured (a skipped job can still give a
 * green workflow run on GitHub). Unconfigured -> NOT_CONFIGURED, whatever the run says. */
export const NEEDS_CONFIG = new Set(['acvp-demo']);

export type Row = (typeof MATRIX)[number] & { run: Run | undefined; status: Status };

/** One row per matrix entry, PASS only for a green run at `sha` (see statusOf / NEEDS_CONFIG). */
export function rows(runs: Run[], sha: string, configured: ReadonlySet<string> = new Set()): Row[] {
  const latest = new Map<string, Run>();
  for (const r of runs) {
    if (r.headSha !== sha) continue;
    const prev = latest.get(r.workflowName);
    if (!prev || (r.createdAt ?? '') > (prev.createdAt ?? '')) latest.set(r.workflowName, r);
  }
  return MATRIX.map((m) => ({
    ...m,
    run: latest.get(m.workflow),
    status: NEEDS_CONFIG.has(m.workflow) && !configured.has(m.workflow) ? ('NOT_CONFIGURED' as Status) : statusOf(latest.get(m.workflow), sha),
  }));
}

const DISCLAIMER = 'Self-tested by United Valuta in public CI. This is not a FIPS 140-3 or CAVP validation, not a certification and not an independent audit; an official validation needs an independent NVLAP-accredited laboratory.';
const counts = (rs: Row[]) => Object.fromEntries((['PASS', 'FAIL', 'NOT_RUN', 'NOT_CONFIGURED'] as Status[]).map((s) => [s, rs.filter((r) => r.status === s).length])) as Record<Status, number>;

export function report(runs: Run[], sha: string, date: string, configured: ReadonlySet<string> = new Set()): string {
  const rs = rows(runs, sha, configured);
  const c = counts(rs);
  return [
    '# UV-PQ Assurance Lab report',
    '',
    `Commit \`${sha}\`, ${date}. PASS ${c.PASS} · FAIL ${c.FAIL} · NOT_RUN ${c.NOT_RUN} · NOT_CONFIGURED ${c.NOT_CONFIGURED} (of ${rs.length}).`,
    '',
    'Self-tested by United Valuta in public CI. This is not a FIPS 140-3 or CAVP validation, not a certification and',
    'not an independent audit; an official validation needs an independent NVLAP-accredited laboratory.',
    '',
    '| Area | Status | What is checked | Run |',
    '|---|---|---|---|',
    ...rs.map((r) => `| ${r.area} | **${r.status}** | ${r.checks} | ${r.run ? `[${r.workflow}](${r.run.url})` : r.workflow} |`),
    '',
  ].join('\n');
}

/** Machine-readable report (report.json): the same rows, for dashboards and for companies that track UV-PQ. */
export function reportJson(runs: Run[], sha: string, date: string, configured: ReadonlySet<string> = new Set()): string {
  const rs = rows(runs, sha, configured);
  return JSON.stringify({
    format: 'uvpq-assurance-report/1', commit: sha, date, disclaimer: DISCLAIMER, counts: counts(rs),
    rows: rs.map((r) => ({ workflow: r.workflow, area: r.area, checks: r.checks, status: r.status, run: r.run?.url ?? null })),
  }, null, 2) + '\n';
}

const esc = (t: string) => t.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!);
const safeUrl = (u: string) => (/^https:\/\/github\.com\//.test(u) ? u : null);

/** Static, script-free public page (index.html) for GitHub Pages or any static host. */
export function reportHtml(runs: Run[], sha: string, date: string, configured: ReadonlySet<string> = new Set()): string {
  const rs = rows(runs, sha, configured);
  const c = counts(rs);
  const cell = (r: Row) => { const u = r.run && safeUrl(r.run.url); return u ? `<a href="${esc(u)}">${esc(r.workflow)}</a>` : esc(r.workflow); };
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>UV-PQ Assurance Lab report ${esc(sha.slice(0, 12))}</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#111}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:.4rem;text-align:left;vertical-align:top}.PASS{color:#05612c}.FAIL{color:#a00}.NOT_RUN,.NOT_CONFIGURED{color:#666}</style>
</head><body>
<h1>UV-PQ Assurance Lab report</h1>
<p>Commit <code>${esc(sha)}</code>, ${esc(date)}. PASS ${c.PASS} · FAIL ${c.FAIL} · NOT_RUN ${c.NOT_RUN} · NOT_CONFIGURED ${c.NOT_CONFIGURED} (of ${rs.length}).</p>
<p>${esc(DISCLAIMER)}</p>
<table><thead><tr><th>Area</th><th>Status</th><th>What is checked</th><th>Run</th></tr></thead><tbody>
${rs.map((r) => `<tr><td>${esc(r.area)}</td><td class="${r.status}"><strong>${r.status}</strong></td><td>${esc(r.checks)}</td><td>${cell(r)}</td></tr>`).join('\n')}
</tbody></table>
<p>Machine-readable: <a href="report.json">report.json</a>. Method: <a href="https://github.com/United-Valuta/uv-pq/blob/main/assurance-lab/README.md">assurance-lab/README.md</a>.</p>
</body></html>
`;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [input, sha, out] = process.argv.slice(2);
  if (!input || !sha) {
    console.error('usage: node tools/assurance-report.ts <runs.json> <commit sha> [out.md]');
    process.exit(2);
  }
  const configured = new Set((process.env.UVPQ_LAB_CONFIGURED ?? '').split(',').filter(Boolean));
  const runs = JSON.parse(fs.readFileSync(input, 'utf8')) as Run[];
  const date = new Date().toISOString().slice(0, 10);
  const md = report(runs, sha, date, configured);
  if (out) {
    fs.writeFileSync(out, md);
    // next to the Markdown: report.json and index.html (the public page)
    const dir = out.replace(/[^/\\]*$/, '');
    fs.writeFileSync(dir + 'report.json', reportJson(runs, sha, date, configured));
    fs.writeFileSync(dir + 'index.html', reportHtml(runs, sha, date, configured));
  } else process.stdout.write(md);
}
