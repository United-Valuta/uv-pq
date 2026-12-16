"""Minimum versions for cryptographic dependencies whose fixes are not all in RustSec (supply-chain gate).

libcrux: the "Verification Theatre" findings (IACR ePrint 2026/192, CVE-2026-76234) were fixed in the 0.0.6/0.0.7
releases of the affected crates. RustSec does not list all of them, so cargo-deny alone would not catch a downgrade.
Every listed libcrux crate in Cargo.lock must be at least FLOOR. Usage: python3 -I tools/deps-floor.py rust/Cargo.lock
"""
import re, sys

# Only the crates that carry cryptography; libcrux-macros/-platform are versioned separately (0.0.4).
FLOOR = {f'libcrux-{c}': (0, 0, 7) for c in ('ml-dsa', 'ml-kem', 'sha3', 'ed25519', 'ecdh', 'hkdf', 'hmac', 'chacha20poly1305', 'curve25519', 'p256')}

def versions(lock):
    for m in re.finditer(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', lock.replace('\r\n', '\n')):
        yield m.group(1), m.group(2)

def check(lock):
    bad, seen = [], 0
    for name, ver in versions(lock):
        for prefix, floor in FLOOR.items():
            if name == prefix:
                seen += 1
                v = tuple(int(x) for x in re.match(r'(\d+)\.(\d+)\.(\d+)', ver).groups())
                if v < floor:
                    bad.append(f'{name} {ver} < {".".join(map(str, floor))}')
    return seen, bad

if __name__ == '__main__':
    seen, bad = check(open(sys.argv[1], encoding='utf-8').read())
    print(f'{seen} crates checked against the floor, {len(bad)} below it')
    for b in bad:
        print('BELOW FLOOR:', b)
    sys.exit(1 if bad or seen == 0 else 0)
