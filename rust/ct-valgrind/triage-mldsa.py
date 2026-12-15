"""Triage gate for memcheck output of libcrux ML-DSA signing (ct-valgrind modes libcrux-mldsa, 2026-12-15).

Every reported context must sit under libcrux `sign_internal` at one of the call sites below. Each site is a branch
the FIPS 204 ML-DSA.Sign algorithm itself takes on values that are either public or a rejection outcome:
  296  SampleInBall(c~): rejection-sampled challenge from the commitment hash; c~ is part of the returned signature
       (for rejected iterations it is not published; same behaviour as the FIPS 204 reference implementation)
  322  ||z||inf >= gamma1 - beta          rejection check (FIPS 204 Alg. 7 line 23)
  326  ||r0||inf >= gamma2 - beta         rejection check (line 23)
  337  ||c t0||inf >= gamma2              rejection check (line 28)
  371  number of ones in the hint > omega rejection check (line 28)
  400  signature encoding of the hint positions: the hint is part of the public signature
The rejection checks only leak whether an iteration is rejected (and, in the norm loop, which coefficient hit the
bound). The reference implementation documents this as acceptable because it does not depend on the secret; the
sign of the coefficient is not leaked. Anything else (another call site, another function, a context outside
sign_internal, or no contexts at all when contexts are expected) is a finding: exit 1.
Usage: python3 -I triage-mldsa.py memcheck-libcrux-mldsa.txt [--expect-contexts]
"""
import re, sys
ALLOWED = {296, 322, 326, 337, 371, 400}
SITE = re.compile(r'sign_internal<.*\(ml_dsa_generic\.rs:(\d+)\)')
HEAD = re.compile(r'==\d+== (Conditional jump or move depends on uninitialised value|Use of uninitialised value)')

def contexts(text):
    blocks, cur = [], None
    for line in text.splitlines():
        if HEAD.search(line):
            cur = [line]; blocks.append(cur)
        elif cur is not None:
            if re.match(r'==\d+== *$', line) or 'Uninitialised value was created' in line:
                cur = None
            else:
                cur.append(line)
    return blocks

def triage(text):
    findings, ok = [], 0
    for b in contexts(text):
        sites = [int(m.group(1)) for l in b for m in [SITE.search(l)] if m]
        if sites and sites[0] in ALLOWED:
            ok += 1
        else:
            findings.append('\n'.join(b[:6]))
    return ok, findings

if __name__ == '__main__':
    text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
    ok, findings = triage(text)
    print(f'{ok} reports at expected FIPS 204 sites, {len(findings)} findings')
    for f in findings:
        print('FINDING:\n' + f)
    if findings or ('--expect-contexts' in sys.argv and ok == 0):
        sys.exit(1)
