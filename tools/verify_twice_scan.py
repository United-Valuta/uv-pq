#!/usr/bin/env python3
"""R27-1 (Assurance Lab): check in the release machine code that every PQ verification calls the backend twice.
std::hint::black_box is "best effort"; this turns the assumption that the two verify runs are not merged into a
measured fact for the build that CI makes.

For each wrapper (uvpq::sig::mldsa_verify, uvpq::sig::slh_verify; every generic instance) the scan counts, inside
the wrapper's own body, direct calls to the backend verify symbol and indirect calls (the second run goes through a
black_box'ed fn pointer, so it is an indirect call). An indirect call counts only when its operand provably holds the
backend address (R28-1). Pass: at least two backend calls. --control: single_verify_control (one backend call) and
single_plus_unrelated_control (one backend call plus an unrelated indirect call) in examples/verify_twice_probe.rs
must both be REJECTED, or the scan proves nothing.

In a PIE build the compiler may take the backend's address from a GOT slot (`call *slot(%rip)`, objdump shows only
`<_DYNAMIC+..>`). With --relocs (objdump -R --demangle BIN) and --syms (nm --demangle BIN) the scan resolves each slot
to the symbol it holds (R_X86_64_RELATIVE addend -> nm, or R_X86_64_GLOB_DAT name), so a slot holding the backend
counts as a load of the backend's address. Without those files a slot never counts.

usage: objdump -d --demangle --no-show-raw-insn BIN | python3 -I tools/verify_twice_scan.py [--control]
       [--relocs relocs.txt --syms syms.txt]
"""
import re, sys

HEAD = re.compile(r'^[0-9a-f]+ <(.+)>:$')
# a tail call is a jump: count jmp/b to the callee and indirect jmp too
DIRECT = re.compile(r'\s(call|callq|jmp|jmpq|bl|b)\s+[0-9a-f]+\s+<(.+)>\s*$')
INDIRECT = re.compile(r'\s(call|callq|jmp|jmpq)\s+\*|\s(blr|br)\s')
WRAPPERS = {
    'mldsa': (re.compile(r'^uvpq::sig::mldsa_verify(::<.*>)?(::h[0-9a-f]{16})?$'),
              re.compile(r'^<uvpq::mldsa_backend::MlDsa(65|87) as uvpq::mldsa_backend::Level>::verify(::h[0-9a-f]{16})?$')),
    'slh': (re.compile(r'^uvpq::sig::slh_verify(::<.*>)?(::h[0-9a-f]{16})?$'),
            re.compile(r'^uvpq::sig::slh_verify_once(::<.*>)?(::h[0-9a-f]{16})?$')),
}

def blocks(lines):
    name, body = None, []
    for l in lines:
        m = HEAD.match(l.rstrip())
        if m:
            if name: yield name, body
            name, body = m.group(1), []
        elif name:
            body.append(l)
    if name: yield name, body

REF = re.compile(r'#\s*([0-9a-f]+)\s+<(.+)>\s*$')  # objdump's comment on a RIP-relative operand: address + label
SLOTS = {}  # GOT slot address -> symbol name it holds (filled from --relocs/--syms)

def arg(flag):
    return sys.argv[sys.argv.index(flag) + 1] if flag in sys.argv else None

def load_slots(relocs, syms):
    names = {}
    for l in open(syms, encoding='utf-8', errors='replace'):
        p = l.rstrip('\n').split(' ', 2)
        if len(p) == 3 and re.fullmatch(r'[0-9a-f]+', p[0]) and p[1] in 'tTwW':
            names.setdefault(int(p[0], 16), p[2])
    for l in open(relocs, encoding='utf-8', errors='replace'):
        p = l.split(None, 2)
        if len(p) < 3 or not re.fullmatch(r'[0-9a-f]+', p[0]): continue
        slot, kind, val = int(p[0], 16), p[1], p[2].strip()
        if kind.endswith('_RELATIVE') and (m := re.fullmatch(r'\*ABS\*\+0x([0-9a-f]+)', val)):
            if int(m.group(1), 16) in names: SLOTS[slot] = names[int(m.group(1), 16)]
        elif kind.endswith(('_GLOB_DAT', '_JUMP_SLOT')):
            SLOTS[slot] = re.sub(r'\+0x[0-9a-f]+$', '', val)

def strip(n):
    return re.sub(r'\+0x[0-9a-f]+$', '', n)

def refers(l, callee):
    m = REF.search(l)
    if not m: return False
    return bool(callee.match(strip(m.group(2))) or callee.match(SLOTS.get(int(m.group(1), 16), '')))

INSN = re.compile(r'^\s*[0-9a-f]+:\s+(\S+)\s*([^#]*?)\s*(#.*)?$')

def split2(ops):
    depth = 0
    for k, ch in enumerate(ops):
        depth += ch == '('; depth -= ch == ')'
        if ch == ',' and depth == 0: return ops[:k].strip(), ops[k + 1:].strip()
    return None

CALLER_SAVED = {'%rax', '%rcx', '%rdx', '%rsi', '%rdi', '%r8', '%r9', '%r10', '%r11'}

def holds_backend(mn, src, comment, callee):
    """Does `mn src` produce the backend's address? lea of the backend symbol, or a load from a GOT slot holding it."""
    m = REF.search(comment or '')
    if not m or '(%rip)' not in src: return False
    if mn.startswith('lea'): return bool(callee.match(strip(m.group(2))))
    return bool(callee.match(SLOTS.get(int(m.group(1), 16), '')))

def calls(body, callee):
    """d: direct calls to the backend; ri: indirect calls whose target provably holds the backend address (GOT slot,
    or a register / stack slot that a mov chain in this body filled from one); u: other indirect calls (R28-1: those
    never count towards the two calls)."""
    d = ri = u = 0; holders = set()
    for l in body:
        if (m := DIRECT.search(l)) and callee.match(strip(m.group(2))): d += 1; continue
        im = INSN.match(l)
        if not im: continue
        mn, ops, comment = im.group(1), im.group(2), im.group(3)
        if mn.startswith('call'):
            if ops.startswith('*'):
                op = ops[1:]
                if op in holders or holds_backend('mov', op, comment, callee): ri += 1
                else: u += 1
            holders -= CALLER_SAVED  # R29-1: the callee may clobber every caller-saved register
            continue
        if mn.startswith('jmp') and ops.startswith('*'):
            op = ops[1:]
            if op in holders or holds_backend('mov', op, comment, callee): ri += 1
            else: u += 1
            continue
        p = split2(ops)
        if mn.startswith(('mov', 'lea')) and p and not mn.startswith(('movs', 'movz', 'movabs')):
            src, dst = p
            if holds_backend(mn, src, comment, callee) or (mn.startswith('mov') and src in holders): holders.add(dst); continue
        # R29-1, fail closed: any other instruction that writes an operand drops it as a holder (AT&T: the last
        # operand is the destination; pop/xchg/cmov/arith included). xchg writes both operands.
        if p:
            holders.discard(p[1].split(',')[-1].strip())
            if mn.startswith('xchg'): holders.discard(p[0])
        elif ops and not mn.startswith(('push', 'cmp', 'test', 'nop')):
            holders.discard(ops.strip())
    return d, ri, u

def ok(d, ri, u):
    return d + ri >= 2

def main():
    lines = sys.stdin.read().splitlines()
    if arg('--relocs') and arg('--syms'):
        load_slots(arg('--relocs'), arg('--syms'))
        print(f'GOT slots resolved: {len(SLOTS)}')
    if '--control' in sys.argv:
        callee = WRAPPERS['mldsa'][1]
        # control 1: one backend call. control 2 (R28-1): one backend call plus one unrelated indirect call.
        for name, want_u in (('single_verify_control', 0), ('single_plus_unrelated_control', 1)):
            found = [calls(b, callee) for n, b in blocks(lines) if n == name]
            if not found: sys.exit(f'control: {name} not found in the binary')
            for d, ri, u in found:
                print(f'control {name}: direct {d}, resolved indirect {ri}, other indirect {u}')
                if d + ri != 1: sys.exit(f'control FAILED ({name}): expected exactly one backend call; the scan cannot see it')
                if u < want_u: sys.exit(f'control FAILED ({name}): the unrelated indirect call is not in the binary')
                if ok(d, ri, u): sys.exit(f'control FAILED ({name}): the rule accepts a single backend call')
        print('control OK: a single backend call is rejected, with and without an unrelated indirect call'); return
    seen = {k: 0 for k in WRAPPERS}; bad = []
    want = {'mldsa': 2, 'slh': 2}  # MlDsa65 + MlDsa87; SLH-DSA-SHA2-128s + 256s
    for n, b in blocks(lines):
        for k, (wrap, callee) in WRAPPERS.items():
            if wrap.match(n):
                d, ri, u = calls(b, callee); seen[k] += 1
                print(f'{n}: direct {d}, resolved indirect {ri}, other indirect {u}')
                if not ok(d, ri, u):
                    bad.append(n)
                    print('  body (for diagnosis, first 80 lines):'); print('\n'.join('  ' + l for l in b[:80]))
    missing = [k for k, v in seen.items() if v == 0]
    if missing:
        cand = sorted({n for n, _ in blocks(lines) if 'verify' in n and ('uvpq' in n or 'Level' in n)})
        print('candidate symbols:'); print('\n'.join(cand[:60]))
        sys.exit(f'wrapper not found (inlined or renamed?): {missing}')
    if bad: sys.exit(f'FAILED, fewer than two verify calls in: {bad}')
    short = [k for k in want if seen[k] < want[k]]
    if short: sys.exit(f'FAILED, fewer wrapper instances than parameter sets: {seen}')
    print(f'verify-twice scan OK: {seen}')

if __name__ == '__main__':
    main()
