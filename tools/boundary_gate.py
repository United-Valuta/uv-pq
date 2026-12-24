#!/usr/bin/env python3
"""Verification-boundary gate (VERIFICATION_BOUNDARY.md). Counts escape hatches in the Rust crypto path
(rust/uvpq/src, production code only: everything from a column-0 `#[cfg(test)]` or `#[cfg(kani)]` line to the end
of its item is skipped) and fails if any count rises above the committed baseline. Lowering a count is always
allowed; then run with --update to lower the baseline. Raising it needs a reviewed edit of the baseline file.

usage: python -I tools/boundary_gate.py [--update]       (run from uv-pq/)
"""
import json, pathlib, re, sys

SRC = pathlib.Path('rust/uvpq/src')
BASELINE = pathlib.Path('formal/boundary-baseline.json')
PATTERNS = {
    'unsafe': re.compile(r'\bunsafe\b'),
    'unwrap': re.compile(r'\.unwrap\(\)'),
    'expect': re.compile(r'\.expect\('),
    'panic': re.compile(r'\b(panic|unreachable|todo|unimplemented)!\('),
    'admit': re.compile(r'\b(admit|assume)\s*\('),   # hax/F* or kani::assume escape hatches in production code
}

def production_lines(text: str):
    skip, depth = False, 0
    for line in text.splitlines():
        if not skip and re.match(r'#\[cfg\((test|kani)\)\]', line):
            skip, depth, opened = True, 0, False
            continue
        if skip:
            depth += line.count('{') - line.count('}')
            if '{' in line: opened = True
            if opened and depth <= 0: skip = False
            continue
        code = line.split('//', 1)[0]            # comments are not code
        code = re.sub(r'"(\\.|[^"\\])*"', '""', code)   # nor string literals
        yield code

def count():
    out = {}
    for f in sorted(SRC.rglob('*.rs')):
        c = {k: 0 for k in PATTERNS}
        for line in production_lines(f.read_text(encoding='utf-8')):
            for k, rx in PATTERNS.items():
                c[k] += len(rx.findall(line))
        out[f.relative_to(SRC).as_posix()] = c
    return out

def main():
    now = count()
    if '--update' in sys.argv:
        old = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
        for f, c in now.items():
            for k, v in c.items():
                if v > old.get(f, {}).get(k, v):
                    sys.exit(f'refusing --update: {f} {k} rises {old[f][k]} -> {v}; edit the baseline by hand, with review')
        BASELINE.write_text(json.dumps(now, indent=1, sort_keys=True) + '\n')
        print('baseline written'); return
    base = json.loads(BASELINE.read_text())
    bad = [f'{f} {k}: {v} > baseline {base.get(f, {}).get(k, 0)}' for f, c in now.items() for k, v in c.items()
           if v > base.get(f, {}).get(k, 0)]
    tot = {k: sum(c[k] for c in now.values()) for k in PATTERNS}
    print('boundary gate totals (production code, rust/uvpq/src):', tot)
    if bad:
        print('\n'.join(bad)); sys.exit('boundary gate FAILED: new escape hatches in the crypto path')
    print('boundary gate OK')

if __name__ == '__main__':
    main()
