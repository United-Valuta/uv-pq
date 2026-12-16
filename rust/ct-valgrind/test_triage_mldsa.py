"""Tests for triage-mldsa.py: real CI memcheck shapes pass, anything outside the allowed sites fails."""
import importlib.util, os, unittest
spec = importlib.util.spec_from_file_location('t', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'triage-mldsa.py'))
t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)

def block(head, frames):
    return '\n'.join([f'==1== {head}'] + [f'==1==    {f}' for f in frames] + ['==1== '])

SIGN = 'by 0x1: sign_internal<P, S, H> (ml_dsa_generic.rs:{})'
class T(unittest.TestCase):
    def test_allowed_sites_pass(self):
        text = block('Conditional jump or move depends on uninitialised value(s)', ['at 0x2: vector_infinity_norm_exceeds<P> (arithmetic.rs:33)', SIGN.format(322)]) + '\n' + \
               block('Use of uninitialised value of size 8', ['at 0x3: serialize<P> (signature.rs:43)', SIGN.format(400)])
        self.assertEqual(t.triage(text), (2, []))
    def test_other_site_is_a_finding(self):
        text = block('Conditional jump or move depends on uninitialised value(s)', ['at 0x2: ntt (ntt.rs:10)', SIGN.format(250)])
        ok, f = t.triage(text)
        self.assertEqual((ok, len(f)), (0, 1))
    def test_outside_sign_internal_is_a_finding(self):
        text = block('Conditional jump or move depends on uninitialised value(s)', ['at 0x2: decrypt (aes.rs:1)', 'by 0x3: main (main.rs:1)'])
        self.assertEqual(len(t.triage(text)[1]), 1)
    def test_origin_lines_are_not_frames(self):
        text = block('Conditional jump or move depends on uninitialised value(s)', [SIGN.format(326), ' Uninitialised value was created by a client request', 'at 0x9: uvct_secret (memcheck_shim.c:5)', SIGN.format(999)])
        self.assertEqual(t.triage(text), (1, []))

    # ARM opt-level 3 shapes from run 49666884613 (objdump windows, shortened).
    NORM = """libcrux_ml_dsa::arithmetic::vector_infinity_norm_exceeds::<P>:
/x/libcrux-ml-dsa-0.0.12/src/arithmetic.rs:33
   4c3f0:	tbz	w10, #0, 4bdac <sign+0x5450>
   4c3f4:	cbz	x9, 485a4 <sign+0x1c48>
   4c400:	tbnz	w10, #0, 485a4 <sign+0x1c48>
   4c404:	add	x0, sp, #0x18, lsl #12"""
    HEADW = """libcrux_ml_dsa::ml_dsa_generic::ml_dsa_65::sign_internal::<P>:
   4859c:	b	485b0 <sign+0x1c54>
   485a0:	tbz	w10, #0, 4bd90 <sign+0x5434>
   485a4:	ldr	x8, [sp, #296]"""
    def test_classify_norm_branch(self):
        self.assertEqual(t.classify(0x4c400, self.NORM), ('N', 'w10', {0x485a4}))
    def test_classify_loop_head_needs_a_norm_target(self):
        self.assertEqual(t.classify(0x485a0, self.HEADW)[:2], ('L?', 'w10'))
    def test_non_branch_is_not_allowed(self):
        self.assertEqual(t.classify(0x4c404, self.NORM)[0], None)
    def test_locate_end_to_end(self):
        wins = {0x4c400: self.NORM, 0x485a0: self.HEADW, 0x9000: self.HEADW.replace('485a0', '9000')}
        orig = t.subprocess.run
        class R:
            def __init__(s, o): s.stdout = o
        t.subprocess.run = lambda args, **k: R(wins[int(args[5].split('=')[1]) + 48])
        try:
            f = ['at 0x%X: sign_internal<P>' % (a + t.PIE_BASE) for a in (0x4c400, 0x485a0, 0x9000)]
            self.assertEqual(t.locate(f, 'bin'), [f[2]])  # loop head without a norm branch into it stays a finding
            self.assertEqual(t.locate(f[1:2], 'bin'), f[1:2])  # loop head alone: no norm target, stays a finding
        finally:
            t.subprocess.run = orig

if __name__ == '__main__':
    unittest.main()
