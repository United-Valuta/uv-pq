// uvpq-tls-check: does an endpoint negotiate a hybrid ML-KEM group? (TLS_INTEGRATION.md §5)
//   node tools/uvpq-tls-check.ts host[:port] [--servername name] [--ca ca.pem] [--timeout ms]
// Certificate checks stay on. Exit codes: 0 = TLS 1.3 with a hybrid group, 1 = connected without one, 2 = error.
import { readFileSync } from 'node:fs';
import { checkPqTls } from '../src/tls.ts';

const args = process.argv.slice(2);
const opt = (name: string) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const target = args.find((a, i) => !a.startsWith('--') && !args[i - 1]?.startsWith('--'));
if (!target) {
  console.error('usage: node tools/uvpq-tls-check.ts host[:port] [--servername name] [--ca ca.pem] [--timeout ms]');
  process.exit(2);
}
const m = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(target);
if (!m) { console.error('bad host[:port]'); process.exit(2); }
const host = m[1]!.replace(/^\[|\]$/g, '');
const port = Number(m[2] ?? 443);
try {
  const ca = opt('--ca');
  const i = await checkPqTls(host, port, { servername: opt('--servername'), ca: ca ? readFileSync(ca) : undefined, timeoutMs: Number(opt('--timeout') ?? 10_000) });
  console.log(`${host}:${port}  ${i.protocol ?? '?'}  group=${i.group ?? 'unknown'}  hybrid=${i.hybrid ? 'yes' : 'no'}  cipher=${i.cipher ?? 'unknown'}`);
  process.exit(i.hybrid && i.protocol === 'TLSv1.3' ? 0 : 1);
} catch (e) {
  console.error(`${host}:${port}  error: ${(e as Error).message}`);
  process.exit(2);
}
