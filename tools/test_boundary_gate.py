#!/usr/bin/env python3
"""Negative controls for boundary_gate.py: test code, comments and strings are not counted; production code is;
a rise above the baseline fails. Run: python -I tools/test_boundary_gate.py (from uv-pq/)."""
import importlib.util, json, pathlib, subprocess, sys, tempfile, shutil
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('g', pathlib.Path(__file__).with_name('boundary_gate.py'))
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)

src = '''fn a() { x.unwrap(); } // y.unwrap() in a comment
fn b() { let s = "z.unwrap() in a string"; }
#[cfg(test)]
mod tests {
    fn t() { q.unwrap(); unsafe { } panic!("x"); }
}
fn c() { unsafe { w.expect("e") }; }
'''
lines = list(g.production_lines(src))
n = {k: sum(len(rx.findall(l)) for l in lines) for k, rx in g.PATTERNS.items()}
assert n == {'unsafe': 1, 'unwrap': 1, 'expect': 1, 'panic': 0, 'admit': 0}, n

# A rise above the baseline fails; run the real gate on a temp copy with one extra unwrap in sig.rs.
root = pathlib.Path.cwd()
with tempfile.TemporaryDirectory() as d:
    d = pathlib.Path(d)
    shutil.copytree(root / 'rust/uvpq/src', d / 'rust/uvpq/src')
    (d / 'formal').mkdir(); shutil.copy(root / 'formal/boundary-baseline.json', d / 'formal/')
    gate = str(pathlib.Path(__file__).with_name('boundary_gate.py').resolve())
    ok = subprocess.run([sys.executable, '-I', gate], cwd=d, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    p = d / 'rust/uvpq/src/sig.rs'; p.write_text(p.read_text(encoding='utf-8') + '\nfn extra() { None::<u8>.unwrap(); }\n', encoding='utf-8')
    bad = subprocess.run([sys.executable, '-I', gate], cwd=d, capture_output=True, text=True)
    assert bad.returncode != 0 and 'sig.rs unwrap' in bad.stdout, bad.stdout + bad.stderr
    up = subprocess.run([sys.executable, '-I', gate, '--update'], cwd=d, capture_output=True, text=True)
    assert up.returncode != 0 and 'refusing --update' in (up.stdout + up.stderr), up.stdout + up.stderr
print('boundary gate self-test: 3/3 pass')
