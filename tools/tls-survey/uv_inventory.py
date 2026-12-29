"""Reproducible TLS inventory of United Valuta's own hosts (2026-12-29).

For every target it records MEASURED facts only (derivations are made in the report, not here):
  - DNS: CNAME chain head and addresses;
  - three TLS 1.3 handshakes with different client offers (Defender's two pitfalls, PQ_TLS_EDGE_PLAN.md):
      hybrid_first  X25519MLKEM768:X25519:P-256   (what current browsers send)
      x25519_first  X25519:X25519MLKEM768:P-256   (a hybrid-capable client that prefers X25519; a server that takes
                                                   the first key share without asking for the hybrid one goes classic)
      pq_only       X25519MLKEM768                (does the server accept the hybrid group at all)
    each with protocol version, cipher suite, negotiated group, server signature type and certificate verification;
  - whether TLS 1.2 is still accepted;
  - the leaf certificate: public-key algorithm and size, signature algorithm, issuer, validity end;
  - HTTP response headers that identify the edge (server, via, x-amz-cf-pop, x-vercel-id, alt-svc, HSTS) for 443.

Usage: python -I uv_inventory.py --targets uv-targets.txt --out <dir>
  targets: one per line, "host" (port 443, with HTTP headers) or "host:port" or "host:port:smtp" (STARTTLS).
Writes <out>/inventory-<UTC date>.jsonl and prints one summary line per target. Needs OpenSSL >= 3.5 and curl.
Light: one connection at a time, a short pause between handshakes, no retries beyond the three offers.
"""
import argparse, datetime, json, os, re, socket, subprocess, sys, time

OFFERS = {'hybrid_first': 'X25519MLKEM768:X25519:P-256', 'x25519_first': 'X25519:X25519MLKEM768:P-256',
          'pq_only': 'X25519MLKEM768'}
HDRS = ('server', 'via', 'x-amz-cf-pop', 'x-cache', 'x-vercel-id', 'alt-svc', 'strict-transport-security')


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')


def run(cmd, timeout=20, inp=b''):
    try:
        p = subprocess.run(cmd, input=inp, capture_output=True, timeout=timeout)
        return (p.stdout + p.stderr).decode('utf-8', 'replace')
    except subprocess.TimeoutExpired:
        return 'TIMEOUT'


def base_cmd(host, port, starttls):
    c = ['openssl', 's_client', '-connect', f'{host}:{port}', '-servername', host]
    if starttls:
        c += ['-starttls', starttls]
    return c


def handshake(host, port, starttls, extra):
    cmd = base_cmd(host, port, starttls) + extra + ['-brief', '-verify_return_error']
    out = run(cmd)
    r = {'cmd': ' '.join(cmd)}
    if out == 'TIMEOUT':
        r['error'] = 'timeout'
        return r
    g = re.search(r'Negotiated TLS1\.3 group:\s*(\S+)', out) or re.search(r'Peer Temp Key:\s*([^,\s]+)', out)
    for k, pat in (('protocol', r'Protocol version:\s*(\S+)'), ('cipher', r'Ciphersuite:\s*(\S+)'),
                   ('signature', r'Signature type:\s*(\S+)')):
        m = re.search(pat, out)
        if m:
            r[k] = m.group(1)
    if g:
        r['group'] = g.group(1)
    r['verified'] = 'Verification: OK' in out
    if 'protocol' not in r:
        first = next((l for l in out.splitlines() if 'error' in l.lower() or 'alert' in l.lower()), 'no handshake')
        r['error'] = re.sub(r'^\S+:error:', '', first)[:140]
    return r


def leaf_cert(host, port, starttls):
    out = run(base_cmd(host, port, starttls) + ['-showcerts'])
    m = re.search(r'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', out, re.S)
    if not m:
        return {'error': 'no certificate'}
    txt = run(['openssl', 'x509', '-noout', '-text'], inp=m.group(0).encode())
    c = {}
    for k, pat in (('public_key', r'Public Key Algorithm:\s*(.+)'), ('key_size', r'Public-Key:\s*\((\d+) bit'),
                   ('curve', r'NIST CURVE:\s*(\S+)'), ('signature_alg', r'Signature Algorithm:\s*(.+)'),
                   ('issuer', r'Issuer:\s*(.+)'), ('not_after', r'Not After\s*:\s*(.+)')):
        mm = re.search(pat, txt)
        if mm:
            c[k] = mm.group(1).strip()
    return c


def dns(host):
    d = {}
    try:
        d['addresses'] = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except socket.gaierror as e:
        d['error'] = str(e)
        return d
    out = run(['nslookup', '-type=CNAME', host], timeout=10)
    m = re.search(r'canonical name\s*=\s*(\S+)', out)
    if m:
        d['cname'] = m.group(1).rstrip('.')
    return d


def headers(host):
    out = run(['curl', '-sI', '--max-time', '12', f'https://{host}/'], timeout=15)
    h = {}
    status = re.search(r'^HTTP/\S+\s+(\d+)', out, re.M)
    if status:
        h['status'] = status.group(1)
    for line in out.splitlines():
        k, _, v = line.partition(':')
        if k.strip().lower() in HDRS:
            h[k.strip().lower()] = v.strip()[:120]
    return h


def main():
    a = argparse.ArgumentParser()
    a.add_argument('--targets', required=True)
    a.add_argument('--out', required=True)
    a.add_argument('--pause', type=float, default=0.5)
    o = a.parse_args()
    ver = run(['openssl', 'version']).strip()
    if not re.search(r'OpenSSL 3\.(5|[6-9])|OpenSSL [4-9]', ver):
        sys.exit(f'needs OpenSSL >= 3.5, found: {ver}')
    os.makedirs(o.out, exist_ok=True)
    day = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')
    path = os.path.join(o.out, f'inventory-{day}.jsonl')
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps({'meta': True, 'openssl': ver, 'started_utc': now(), 'offers': OFFERS}) + '\n')
        for line in open(o.targets, encoding='utf-8'):
            t = line.strip()
            if not t or t.startswith('#'):
                continue
            parts = t.split(':')
            host, port = parts[0], int(parts[1]) if len(parts) > 1 else 443
            starttls = parts[2] if len(parts) > 2 else None
            r = {'target': t, 'host': host, 'port': port, 'starttls': starttls, 'at_utc': now(), 'dns': dns(host)}
            if 'error' in r['dns']:
                f.write(json.dumps(r) + '\n')
                print(f'{t}: no DNS')
                continue
            for name, offer in OFFERS.items():
                r[name] = handshake(host, port, starttls, ['-tls1_3', '-groups', offer])
                time.sleep(o.pause)
            r['tls12'] = handshake(host, port, starttls, ['-tls1_2'])
            r['tls12_accepted'] = 'protocol' in r['tls12']
            r['cert'] = leaf_cert(host, port, starttls)
            if port == 443 and not starttls:
                r['http'] = headers(host)
            f.write(json.dumps(r) + '\n')
            print(f"{t}: hybrid_first={r['hybrid_first'].get('group', r['hybrid_first'].get('error'))} "
                  f"x25519_first={r['x25519_first'].get('group', r['x25519_first'].get('error'))} "
                  f"pq_only={r['pq_only'].get('group', r['pq_only'].get('error'))} tls12={r['tls12_accepted']} "
                  f"cert={r['cert'].get('public_key', '?')}")
    print('written:', path)


if __name__ == '__main__':
    main()
