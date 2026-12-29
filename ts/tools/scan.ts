// uvpq-scan: free "quantum-ready" check for a public HTTPS endpoint.
// One normal TLS handshake per probe; nothing intrusive.
//   node tools/scan.ts <host[:port]> [...] [--json]
// Reports:
//   - hybrid PQ key exchange (TLS 1.3 group X25519MLKEM768) — protects against harvest-now-decrypt-later
//   - classical-only fallback still accepted (normal today; informational)
//   - certificate chain: key types, expiry, ECDSA P-256 *CA* keys (Chrome announced distrust of P-256 CA keys from 2027-03-15)
// Certificates in the public WebPKI are not post-quantum anywhere yet; this is reported as information, not as a failure.
import * as tls from 'node:tls';
import { frameworkProps } from './cbom.ts';

interface ChainEntry { subject: string; issuer: string; key: string; notAfter: string; isCa: boolean }
interface Probe { ok: boolean; group?: string; protocol?: string; chain?: ChainEntry[]; error?: string }

function keyDesc(c: tls.DetailedPeerCertificate): string {
  const curve = (c as unknown as { asn1Curve?: string }).asn1Curve;
  if (curve) return `ECDSA ${curve === 'prime256v1' ? 'P-256' : curve === 'secp384r1' ? 'P-384' : curve}`;
  if (c.bits) return `RSA-${c.bits}`;
  return 'unknown';
}

function probe(host: string, port: number, group: string): Promise<Probe> {
  return new Promise((resolve) => {
    const s = tls.connect({ host, port, servername: host, ecdhCurve: group, minVersion: 'TLSv1.3', timeout: 10000 }, () => {
      const info = s.getEphemeralKeyInfo() as { name?: string };
      const chain: ChainEntry[] = [];
      const seen = new Set<string>();
      let c: tls.DetailedPeerCertificate | undefined = s.getPeerCertificate(true);
      let first = true;
      while (c && c.fingerprint256 && !seen.has(c.fingerprint256)) {
        seen.add(c.fingerprint256);
        chain.push({ subject: String(c.subject?.CN ?? ''), issuer: String(c.issuer?.CN ?? ''), key: keyDesc(c), notAfter: c.valid_to, isCa: !first });
        first = false;
        c = c.issuerCertificate;
      }
      const r: Probe = { ok: true, group: info?.name, protocol: s.getProtocol() ?? undefined, chain };
      s.end();
      resolve(r);
    });
    s.on('error', (e) => resolve({ ok: false, error: e.message }));
    s.on('timeout', () => {
      s.destroy();
      resolve({ ok: false, error: 'timeout' });
    });
  });
}

/**
 * NL handbook / EU roadmap / ECCG ACM v3 fields (same as the CBOM, docs/EU_PROFILE.md) for the key exchange the
 * endpoint negotiated: the hybrid group if it was accepted, otherwise the classical fallback group.
 */
export function keyExchangeFrameworks(group: string | null | undefined, hybrid: boolean): Record<string, string> {
  const name = hybrid ? 'X25519MLKEM768' : group === 'X25519' || !group ? 'X25519' : `ECDH ${group}`;
  const props = frameworkProps({ name, primitive: hybrid ? 'kem' : 'key-agree', q: hybrid ? 'pq-hybrid' : 'quantum-vulnerable', urgency: hybrid ? 'OK' : 'HIGH', why: '', nistQ: hybrid ? 3 : undefined });
  return Object.fromEntries(props.map((p) => [p.name.replace('uvpq:cbom:', ''), p.value]));
}

export async function scan(target: string) {
  const [host, p] = target.split(':');
  const port = p ? parseInt(p, 10) : 443;
  const pq = await probe(host, port, 'X25519MLKEM768');
  const classic = await probe(host, port, 'X25519:P-256:P-384');
  const chain = pq.chain ?? classic.chain ?? [];
  const now = Date.now();
  const findings: string[] = [];
  const pqOk = pq.ok && pq.group === 'X25519MLKEM768';
  findings.push(pqOk
    ? 'OK    hybrid post-quantum key exchange (X25519MLKEM768) is supported'
    : 'RISK  no hybrid post-quantum key exchange: recorded traffic could be decrypted later (harvest-now-decrypt-later)');
  if (classic.ok) findings.push('INFO  classical-only clients are still accepted (normal during migration)');
  for (const e of chain) {
    const days = Math.round((Date.parse(e.notAfter) - now) / 86400000);
    if (e.isCa && e.key === 'ECDSA P-256') findings.push(`WARN  CA "${e.subject}" uses an ECDSA P-256 key: affected by Chrome's announced P-256 CA distrust`);
    if (!e.isCa && days < 30) findings.push(`WARN  leaf certificate expires in ${days} days`);
  }
  findings.push('INFO  certificate signatures are classical (RSA/ECDSA) — post-quantum WebPKI certificates are not deployable yet');
  const kexGroup = pqOk ? pq.group : classic.ok ? (classic.group ?? null) : null;
  return { target: `${host}:${port}`, pqKeyExchange: pqOk, group: pq.group ?? null, frameworks: pq.ok || classic.ok ? keyExchangeFrameworks(kexGroup, pqOk) : {}, protocol: pq.protocol ?? classic.protocol ?? null, chain, findings, error: pq.ok || classic.ok ? undefined : pq.error };
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const targets = args.filter((a) => a !== '--json');
  if (!targets.length) {
    console.error('usage: node tools/scan.ts <host[:port]> [...] [--json]');
    process.exit(2);
  }
  const results = [];
  for (const t of targets) results.push(await scan(t));
  if (json) console.log(JSON.stringify(results, null, 1));
  else for (const r of results) {
    console.log(`\n${r.target}  (${r.protocol ?? 'no TLS'})${r.error ? '  error: ' + r.error : ''}`);
    for (const e of r.chain) console.log(`   ${e.isCa ? 'CA  ' : 'leaf'} ${e.subject.padEnd(28)} ${e.key.padEnd(12)} until ${e.notAfter}`);
    for (const f of r.findings) console.log('   ' + f);
    for (const [k, v] of Object.entries(r.frameworks)) console.log(`   ${k}: ${v}`);
  }
}
