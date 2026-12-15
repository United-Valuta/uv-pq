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

if __name__ == '__main__':
    unittest.main()
