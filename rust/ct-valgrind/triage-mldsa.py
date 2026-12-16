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
ARM builds (opt-level 3) inline the norm checks so that the innermost frame has no line number (5 contexts in run
49666884613). With --locate BINARY such a context is resolved from the disassembly (valgrind loads the PIE at
0x108000) and allowed only if:
  N  the reported instruction is a test-and-branch (tbz/tbnz/cbz/cbnz) and the source lines in the window before it
     name arithmetic::vector_infinity_norm_exceeds: the norm rejection checks (sites 322/326/337), or
  L  the reported instruction is a tbz/tbnz on the same flag register and the instruction right after it is the
     target of an allowed N branch: the head of the same rejection loop.
Anything else stays a finding. This is triage of where the branch is, not a proof that it is constant time.
Usage: python3 -I triage-mldsa.py memcheck-libcrux-mldsa.txt [--expect-contexts] [--locate BINARY]
"""
import re, subprocess, sys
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

PIE_BASE = 0x108000
INSN = re.compile(r'^\s*([0-9a-f]+):\s+(\w+)\s+([^<]*?)(?:\s+<|$)')

def classify(off, window):
    """window: objdump -d -l -C --no-show-raw-insn text from off - 48 to off + 8. Returns (kind, register, targets)."""
    lines = window.splitlines()
    insn = {int(m.group(1), 16): (m.group(2), m.group(3).strip()) for l in lines for m in [INSN.match(l)] if m}
    if off not in insn:
        return None, None, set()
    op, args = insn[off]
    if op not in ('tbz', 'tbnz', 'cbz', 'cbnz'):
        return None, None, set()
    reg = args.split(',')[0].strip()
    before = '\n'.join(l for l in lines if not (INSN.match(l) and int(INSN.match(l).group(1), 16) > off))
    if 'vector_infinity_norm_exceeds' in before:
        tgt = args.split(',')[-1].strip()
        return 'N', reg, {int(tgt, 16)} if re.fullmatch(r'[0-9a-f]+', tgt) else set()
    return 'L?', reg, set()

def locate(findings, binary):
    """Resolve findings without line info; returns the findings that remain."""
    def window(off):
        return subprocess.run(['objdump', '-d', '-l', '-C', '--no-show-raw-insn', f'--start-address={off - 48}',
                               f'--stop-address={off + 8}', binary], capture_output=True, text=True).stdout
    addr = {f: int(m.group(1), 16) - PIE_BASE for f in findings for m in [re.search(r'at 0x([0-9A-Fa-f]+)', f)] if m}
    cls = {f: classify(a, window(a)) for f, a in addr.items()}
    targets = {t for k, r, ts in cls.values() if k == 'N' for t in ts}
    norm_regs = {r for k, r, ts in cls.values() if k == 'N'}
    keep = []
    for f in findings:
        k, r, _ = cls.get(f, (None, None, set()))
        if k == 'N' or (k == 'L?' and r in norm_regs and addr[f] + 4 in targets):
            continue
        keep.append(f)
    return keep

if __name__ == '__main__':
    text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
    ok, findings = triage(text)
    if '--locate' in sys.argv and findings:
        rest = locate(findings, sys.argv[sys.argv.index('--locate') + 1])
        print(f'{len(findings) - len(rest)} reports without line info located at FIPS 204 norm-check branches')
        ok, findings = ok + len(findings) - len(rest), rest
    print(f'{ok} reports at expected FIPS 204 sites, {len(findings)} findings')
    for f in findings:
        print('FINDING:\n' + f)
    if findings or ('--expect-contexts' in sys.argv and ok == 0):
        sys.exit(1)
