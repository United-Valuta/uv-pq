"""Dated, reproducible survey of the TLS 1.3 key exchange that public websites negotiate.

Purpose: a fair comparison ("UV's site negotiates X25519MLKEM768; N % of a fixed public sample does") without naming
anyone. Each site gets ONE ordinary TLS handshake on port 443, like a browser visit: no probing, no retries
beyond one, one connection at a time, a pause between sites.

The client offers what current browsers offer: X25519MLKEM768 first, then X25519 and P-256. The server picks.
Needs OpenSSL >= 3.5 (prints "Negotiated TLS1.3 group").

Usage: python -I survey.py --list <file: one domain per line, or rank,domain CSV> --top N --out <dir> [--pause 0.5]
Writes <out>/survey-<UTC date>.jsonl (one line per site) and <out>/summary-<UTC date>.json (counts, list sha256,
OpenSSL version, client offer). The list itself is not redistributed; its source and sha256 are recorded.
"""
import argparse, datetime, hashlib, json, os, re, subprocess, sys, time

OFFER = 'X25519MLKEM768:X25519:P-256'
GROUP_RE = re.compile(r'Negotiated TLS1\.3 group:\s*(\S+)')
PROTO_RE = re.compile(r'Protocol\s*:\s*(\S+)|New, (TLSv[\d.]+)')


def probe(domain, timeout):
    cmd = ['openssl', 's_client', '-connect', f'{domain}:443', '-servername', domain, '-groups', OFFER,
           '-brief', '-verify_return_error']
    try:
        p = subprocess.run(cmd, input=b'', capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'error': 'timeout'}
    out = (p.stdout + p.stderr).decode('utf-8', 'replace')
    g = GROUP_RE.search(out)
    pr = re.search(r'Protocol version:\s*(\S+)', out)
    if not g and not pr:
        first = next((l for l in out.splitlines() if 'error' in l.lower()), 'no handshake')
        return {'error': re.sub(r'^\S+:error:', '', first)[:120]}
    return {'protocol': pr.group(1) if pr else None, 'group': g.group(1) if g else None,
            'verified': 'Verification: OK' in out}


def main():
    a = argparse.ArgumentParser()
    a.add_argument('--list', required=True)
    a.add_argument('--list-source', default='(state the public source and its date)')
    a.add_argument('--top', type=int, default=1000)
    a.add_argument('--out', required=True)
    a.add_argument('--pause', type=float, default=0.5)
    a.add_argument('--timeout', type=float, default=10)
    a.add_argument('--also', action='append', default=[], help='extra domain(s) measured the same way, reported separately')
    o = a.parse_args()
    raw = open(o.list, 'rb').read()
    domains = []
    for line in raw.decode('utf-8', 'replace').splitlines():
        d = line.strip().split(',')[-1].strip().lower()
        if d and re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}', d) and d not in domains:
            domains.append(d)
        if len(domains) >= o.top:
            break
    ver = subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()
    if not re.search(r'OpenSSL 3\.(5|[6-9])|OpenSSL [4-9]', ver):
        sys.exit(f'needs OpenSSL >= 3.5, found: {ver}')
    day = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')
    os.makedirs(o.out, exist_ok=True)
    counts, extra = {}, []
    with open(os.path.join(o.out, f'survey-{day}.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
        for i, d in enumerate(domains + o.also, 1):
            r = {'rank': i if i <= len(domains) else None, 'domain': d, 'at': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')}
            r.update(probe(d, o.timeout))
            f.write(json.dumps(r) + '\n')
            if r['rank'] is None:
                extra.append(r)
            else:
                k = r.get('group') or ('error' if 'error' in r else 'no TLS 1.3 group')
                counts[k] = counts.get(k, 0) + 1
            time.sleep(o.pause)
    reached = sum(v for k, v in counts.items() if k != 'error')
    hybrid = sum(v for k, v in counts.items() if 'MLKEM' in k.upper())
    summary = {'date_utc': day, 'openssl': ver, 'client_offer': OFFER, 'list_source': o.list_source,
               'list_sha256': hashlib.sha256(raw).hexdigest(), 'sample_size': len(domains), 'reached': reached,
               'counts': dict(sorted(counts.items(), key=lambda x: -x[1])),
               'hybrid_pq_share_of_reached': round(hybrid / reached, 4) if reached else None, 'also_measured': extra}
    json.dump(summary, open(os.path.join(o.out, f'summary-{day}.json'), 'w', encoding='utf-8'), indent=2)
    print(json.dumps({k: summary[k] for k in ('date_utc', 'sample_size', 'reached', 'counts', 'hybrid_pq_share_of_reached')}))
    for r in extra:
        print('also:', json.dumps(r))


if __name__ == '__main__':
    main()
