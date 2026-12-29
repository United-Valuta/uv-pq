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

_SUB = {}
for _r in ('ax', 'bx', 'cx', 'dx'):
    for _v in ('r' + _r, 'e' + _r, _r, _r[0] + 'l', _r[0] + 'h'): _SUB['%' + _v] = '%r' + _r
for _r in ('si', 'di', 'bp', 'sp'):
    for _v in ('r' + _r, 'e' + _r, _r, _r + 'l'): _SUB['%' + _v] = '%r' + _r
for _n in range(8, 16):
    for _v in ('', 'd', 'w', 'b'): _SUB[f'%r{_n}{_v}'] = f'%r{_n}'

for _n in range(31):
    _SUB[f'w{_n}'] = f'x{_n}'  # aarch64: a w-register write zero-extends over the x-register
_SUB['wsp'] = 'sp'

def reg(op):
    """R30-1: a write to a subregister (eax, cl, r8d ...) is a write to the full register."""
    return _SUB.get(op.strip(), op.strip())

CALLER_SAVED = {'%rax', '%rcx', '%rdx', '%rsi', '%rdi', '%r8', '%r9', '%r10', '%r11'}
A64_CALLER_SAVED = {f'x{_n}' for _n in range(19)} | {'x30'}

X86_REG = re.compile(r'%[a-z0-9]+')
A64_REG = re.compile(r'\b(?:[xw](?:[12]?[0-9]|30)|w?sp)\b')

def memregs(op):
    """R31-1: the registers a memory operand's address depends on (base and index): `0x8(%rsp)`, `(%rbx,%rcx,8)`,
    `[x19, #8]`, `[x1, x2, lsl #3]`. A plain register operand has none."""
    if '(' in op: return {reg(r) for r in X86_REG.findall(op[op.index('('):])}
    if '[' in op: return {reg(r) for r in A64_REG.findall(op[op.index('['):])}
    return set()

def kill(holders, regs):
    """Drop every holder that is one of `regs`, or a memory holder whose base/index is one of `regs` (R31-1: writing
    the base register changes which memory location the holder names)."""
    regs = {reg(r) for r in regs}
    for h in list(holders):
        if h in regs or memregs(h) & regs: holders.discard(h)

# R31-2: instructions whose destination is implicit (not in the operand list). Fail closed: the widest set each writes.
_RAX_RDX = {'%rax', '%rdx'}
IMPLICIT = {}
for _m in ('cltq', 'cqto', 'cltd', 'cwtl', 'cwtd', 'cbtw', 'cdqe', 'cqo', 'cdq', 'cwde', 'cwd', 'cbw',
           'rdtsc', 'rdpmc', 'rdmsr', 'xgetbv', 'cmpxchg8b', 'cmpxchg16b'):
    IMPLICIT[_m] = _RAX_RDX
IMPLICIT.update({'cpuid': {'%rax', '%rbx', '%rcx', '%rdx'}, 'rdtscp': {'%rax', '%rdx', '%rcx'},
                 'syscall': {'%rcx', '%r11', '%rax'}, 'sysenter': {'%rcx', '%r11', '%rax', '%rsp'},
                 'leave': {'%rsp', '%rbp'}, 'leaveq': {'%rsp', '%rbp'}, 'enter': {'%rsp', '%rbp'},
                 'enterq': {'%rsp', '%rbp'}, 'lahf': {'%rax'}, 'xlat': {'%rax'}, 'xlatb': {'%rax'}})
ONE_OP_RAX_RDX = re.compile(r'^(mul|div|imul|idiv)[bwlq]?$')   # one-operand form: rdx:rax = rax * op, rax / op
STRING_OP = re.compile(r'^(movs|stos|lods|scas|cmps|ins|outs)[bwlqd]?$')
STACK_OP = re.compile(r'^(push|pop)(f|fq|fw|fl)?[wlq]?$')
PREFIXES = {'rep', 'repz', 'repe', 'repnz', 'repne', 'lock', 'notrack', 'bnd', 'cs', 'ds', 'es', 'ss', 'fs', 'gs',
            'data16', 'addr32'}

def implicit_writes(mn, ops):
    """R31-2: registers an x86 instruction writes that are not its (AT&T last) destination operand."""
    w = set(IMPLICIT.get(mn, ()))
    if ONE_OP_RAX_RDX.match(mn) and ops and split2(ops) is None: w |= _RAX_RDX
    if mn.startswith('cmpxchg'): w.add('%rax')
    # string ops: rsi/rdi advance, rcx counts down under rep, lods loads rax. Told apart from SSE movsd/cmpsd/movss
    # by their segment-qualified string operands (or no operands).
    if STRING_OP.match(mn) and (not ops or '%es:' in ops or '%ds:' in ops):
        w |= {'%rsi', '%rdi', '%rcx'} | ({'%rax'} if mn.startswith(('lods', 'scas', 'cmps', 'ins')) else set())
    if STACK_OP.match(mn): w.add('%rsp')  # push/pop move rsp, so every rsp-based stack holder names another slot
    if mn == 'mulx':
        p = split2(ops)
        if p and (q := split2(p[1])): w |= {reg(q[0]), reg(q[1])}  # mulx writes its last two operands
    return w

def a64_split(ops):
    out, depth, cur = [], 0, ''
    for ch in ops:
        depth += ch in '[{'; depth -= ch in ']}'
        if ch == ',' and depth == 0: out.append(cur.strip()); cur = ''
        else: cur += ch
    if cur.strip(): out.append(cur.strip())
    return out

A64_NO_DST = re.compile(r'^(st|cmp|cmn|tst|ccmp|ccmn|fcmp|b(\..*)?$|bl$|blr|br$|ret|cbn?z|tbn?z|prfm|dmb|dsb|isb|'
                        r'hint|nop|bti|pac|aut|msr|svc|brk|udf|yield|wf[ei]|sev|clrex)')

def a64_writes(mn, ops):
    """R31-2, aarch64 (destination first): the first operand of anything that is not a store/compare/branch; both
    registers of a load pair; the base register of a pre-/post-index access (`[x1, #8]!`, `[x1], #8`); a status
    register of an exclusive store (stxr w2, ...); every caller-saved register after bl/blr."""
    p = a64_split(ops); w = set()
    if mn in ('bl', 'blr', 'blraa', 'blrab', 'blraaz', 'blrabz'): w |= A64_CALLER_SAVED
    if re.match(r'^st[l]?xr|^st[l]?xp', mn) and p: w.add(reg(p[0]))  # exclusive store writes its status register
    if p and not A64_NO_DST.match(mn):
        w.add(reg(p[0]))
        if re.match(r'^ld[a-z]*p', mn) and len(p) > 1: w.add(reg(p[1]))
        if mn.startswith('cas') and mn.rstrip('ablh').endswith('p') and len(p) > 1: w.add(reg(p[1]))
    for k, o in enumerate(p):  # pre-index `[x1, #8]!` and post-index `[x1], #8` write the base back
        if o.startswith('[') and (o.endswith('!') or (o.endswith(']') and k + 1 < len(p))):
            if (m := A64_REG.search(o)): w.add(reg(m.group(0)))
    return {r for r in w if A64_REG.fullmatch(r) or r.startswith('x')}

def a64_line(l):
    """aarch64 objdump: `addr:  mnemonic  ops  // comment`; '#' is an immediate there, not a comment."""
    m = re.match(r'^\s*[0-9a-f]+:\s+(\S+)\s*(.*?)\s*(//.*)?$', l.rstrip())
    if not m: return None
    ops = m.group(2)
    if not ops or '%' in ops or not A64_REG.match(a64_split(ops)[0]): return None
    return m.group(1), ops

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
        if (m := DIRECT.search(l)) and callee.match(strip(m.group(2))):
            d += 1
            # R31: a direct call to the backend clobbers caller-saved registers like any other call
            if m.group(1) in ('call', 'callq'): kill(holders, CALLER_SAVED)
            elif m.group(1) == 'bl': kill(holders, A64_CALLER_SAVED)
            continue
        if (a := a64_line(l)):  # aarch64: destination first; never seeds a holder, only drops (fail closed)
            kill(holders, a64_writes(*a)); continue
        im = INSN.match(l)
        if not im: continue
        mn, ops, comment = im.group(1), im.group(2), im.group(3)
        while mn in PREFIXES and ops:  # rep/lock/notrack/bnd/segment prefixes: the real mnemonic follows
            mn, _, ops = ops.partition(' '); ops = ops.strip()
        if mn == 'bl' or mn.startswith('blr'): kill(holders, A64_CALLER_SAVED); continue
        if mn.startswith('call'):
            if ops.startswith('*'):
                op = ops[1:]
                if reg(op) in holders or holds_backend('mov', op, comment, callee): ri += 1
                else: u += 1
            kill(holders, CALLER_SAVED)  # R29-1/R31-1: the callee may clobber every caller-saved register
            continue
        if mn.startswith('jmp') and ops.startswith('*'):
            op = ops[1:]
            if reg(op) in holders or holds_backend('mov', op, comment, callee): ri += 1
            else: u += 1
            continue
        kill(holders, implicit_writes(mn, ops))  # R31-2: implicit destinations (cltq, mul, cpuid, rep stos, ...)
        p = split2(ops)
        if mn.startswith(('mov', 'lea')) and p and not mn.startswith(('movs', 'movz', 'movabs')):
            src, dst = reg(p[0]), reg(p[1])
            if mn in ('mov', 'movq', 'lea', 'leaq') and p[1].strip() == dst and (holds_backend(mn, p[0], comment, callee) or (mn.startswith('mov') and src in holders)):
                kill(holders, {dst}); holders.add(dst); continue  # R31-1: dst's memory holders name new slots
        # R29-1, fail closed: any other instruction that writes an operand drops it as a holder (AT&T: the last
        # operand is the destination; pop/xchg/cmov/arith included). xchg/xadd write both operands. R31-1: a
        # register write also drops every memory holder addressed through that register.
        if p:
            last = p[1].split(',')[-1]
            holders.discard(last.strip()); kill(holders, {reg(last)})
            if mn.startswith(('xchg', 'xadd')): holders.discard(p[0].strip()); kill(holders, {reg(p[0])})
        elif ops and not mn.startswith(('push', 'cmp', 'test', 'nop')):
            holders.discard(ops.strip()); kill(holders, {reg(ops)})
    return d, ri, u

def ok(d, ri, u):
    return d + ri >= 2

def selftest():
    """Synthetic objdump snippets: each holder chain broken by a register/memory write (R29-1, R31-1, R31-2) must NOT
    count as a resolved indirect call; the unbroken chain must. Run with --selftest (no stdin)."""
    B = '<uvpq::mldsa_backend::MlDsa65 as uvpq::mldsa_backend::Level>::verify'
    callee = WRAPPERS['mldsa'][1]
    CALL = f'  401000:\tcall   401100 <{B}>'
    def LEA(r): return f'  401005:\tlea    0xf4(%rip),{r}        # 401100 <{B}>'
    def I(t): return '  40100c:\t' + t.replace(' ', '\t', 1)
    def run(*body): return calls(list(body), callee)
    res = []
    def check(name, got, want):
        res.append(got == want); print(f'  {"PASS" if got == want else "FAIL"}  {name}: got {got}, want {want}')
    # behaviour kept: controls and the unbroken chains
    check('single backend call rejected', ok(*run(CALL)), False)
    check('single + unrelated indirect rejected', ok(*run(CALL, I('call *%r12'))), False)
    check('direct + lea-register chain accepted', run(CALL, LEA('%rbx'), I('call *%rbx')), (1, 1, 0))
    check('direct + stack-slot chain accepted', run(CALL, LEA('%rax'), I('mov %rax,0x8(%rsp)'), I('call *0x8(%rsp)')), (1, 1, 0))
    SLOTS[0x404f00] = B
    check('direct + GOT slot accepted', run(CALL, I('call *0x2f00(%rip)        # 404f00 <_DYNAMIC+0x10>')), (1, 1, 0))
    del SLOTS[0x404f00]
    check('R31: holder in caller-saved reg dies at the direct backend call', run(LEA('%rax'), CALL, I('call *%rax')), (1, 0, 1))
    # R31-1: memory holders die when their base/index register is written
    mem = [('add $0x10,%rsp', '0x8(%rsp)'), ('sub $0x10,%rsp', '0x8(%rsp)'), ('push %rbx', '0x8(%rsp)'),
           ('pop %rcx', '0x8(%rsp)'), ('mov %r12,%rbx', '(%rbx)'), ('mov $0x0,%ebx', '(%rbx)'),
           ('lea 0x8(%rbx),%rbx', '(%rbx)'), ('inc %ecx', '(%rbx,%rcx,8)'), ('xchg %rbx,%r13', '(%rbx)'),
           ('mov %rax,%rbx', '(%rbx)'), ('leave', '-0x8(%rbp)'), ('cpuid', '(%rbx)')]
    for brk, slot in mem:
        check(f'R31-1 kept without break: {slot}', run(CALL, LEA('%rax'), I(f'mov %rax,{slot}'), I(f'call *{slot}')), (1, 1, 0))
        check(f'R31-1 {brk!r} breaks holder {slot}', run(CALL, LEA('%rax'), I(f'mov %rax,{slot}'), I(brk), I(f'call *{slot}')), (1, 0, 1))
    check('R31-1 caller-saved base dies at a call', run(CALL, LEA('%rbx'), I('mov %rbx,(%rdi)'), I('call 402000 <other>'), I('call *(%rdi)')), (1, 0, 1))
    # R31-2: implicit destinations
    imp = [('cltq', '%rax'), ('cqto', '%rax'), ('cqto', '%rdx'), ('cltd', '%rdx'), ('cwtl', '%rax'), ('cwtd', '%rdx'),
           ('mul %rcx', '%rax'), ('mulq %r8', '%rdx'), ('imul %rcx', '%rdx'), ('div %rcx', '%rax'), ('idivl 0x8(%rsp)', '%rdx'),
           ('cpuid', '%rax'), ('cpuid', '%rbx'), ('cpuid', '%rcx'), ('cpuid', '%rdx'), ('rdtsc', '%rax'), ('rdtsc', '%rdx'),
           ('rdtscp', '%rcx'), ('movsb %ds:(%rsi),%es:(%rdi)', '%rsi'), ('rep movsq %ds:(%rsi),%es:(%rdi)', '%rcx'),
           ('rep stos %rax,%es:(%rdi)', '%rdi'), ('stos %al,%es:(%rdi)', '%rdi'), ('lods %ds:(%rsi),%al', '%rax'),
           ('lods %ds:(%rsi),%al', '%rsi'), ('repz cmpsb %es:(%rdi),%ds:(%rsi)', '%rcx'),
           ('repnz scas %es:(%rdi),%al', '%rdi'), ('syscall', '%rcx'), ('syscall', '%r11'), ('syscall', '%rax'),
           ('cmpxchg %rcx,(%rdx)', '%rax'), ('lock cmpxchg %rcx,(%rdx)', '%rax'), ('mulx %rcx,%rbx,%rsi', '%rbx')]
    for brk, r in imp:
        check(f'R31-2 kept without break: {r}', run(CALL, LEA(r), I(f'call *{r}')), (1, 1, 0))
        check(f'R31-2 {brk!r} breaks holder {r}', run(CALL, LEA(r), I(brk), I(f'call *{r}')), (1, 0, 1))
    check('R31-2 rdtsc keeps %rcx (no over-drop)', run(CALL, LEA('%rcx'), I('rdtsc'), I('call *%rcx')), (1, 1, 0))
    check('R31-2 SSE movsd keeps %rsi (not a string op)', run(CALL, LEA('%rsi'), I('movsd %xmm0,%xmm1'), I('call *%rsi')), (1, 1, 0))
    check('prefix: notrack call clears caller-saved', run(CALL, LEA('%rax'), I('notrack call *%rdx'), I('call *%rax')), (1, 0, 2))
    # aarch64: the scan never seeds a holder there; check the write sets and the memory-holder drop it applies
    a = {'add x19, x19, #0x10': {'x19'}, 'ldp x19, x20, [sp], #16': {'x19', 'x20', 'sp'},
         'ldp w1, w2, [x3]': {'x1', 'x2'}, 'ldr x0, [x1, #8]!': {'x0', 'x1'}, 'ldr x0, [x1], #8': {'x0', 'x1'},
         'str x0, [x1], #8': {'x1'}, 'str x0, [x1, #8]': set(), 'stp x29, x30, [sp, #-16]!': {'sp'},
         'stxr w2, x0, [x1]': {'x2'}, 'mov w8, w9': {'x8'}, 'cmp x0, x1': set(), 'blr x8': A64_CALLER_SAVED}
    for line, want in a.items():
        mn, ops = a64_line('  401000:\t' + line.replace(' ', '\t', 1))
        check(f'aarch64 writes of {line!r}', a64_writes(mn, ops), want)
    for line, slot in (('add x19, x19, #0x10', '[x19, #8]'), ('ldp x19, x20, [sp], #16', '[sp, #8]'),
                       ('ldr x0, [x1, #8]!', '[x1]'), ('str x3, [x2], #8', '[x5, x2, lsl #3]'),
                       ('ldr w2, [x0]', '[x1, x2]')):
        h = {slot, 'x21'}; mn, ops = a64_line('  401000:\t' + line.replace(' ', '\t', 1))
        kill(h, a64_writes(mn, ops)); check(f'R31-1 aarch64 {line!r} breaks memory holder {slot}', h, {'x21'})
    check('aarch64 body is not counted as resolved indirect', run(f'  401000:\tbl\t401100 <{B}>',
          '  401004:\tldr\tx8, [x19, #8]', '  401008:\tblr\tx8'), (1, 0, 0))
    n = sum(res)
    print(f'verify-twice scan self-test: {n}/{len(res)} pass')
    if n != len(res): sys.exit('self-test FAILED')

def main():
    if '--selftest' in sys.argv: selftest(); return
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
