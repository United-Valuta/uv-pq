"""Static zeroization gate (2026-12-11). Fails if
  1. ml-kem, ml-dsa or slh-dsa is a dependency of uvpq or ct-valgrind without its `zeroize` feature
     (without it they leave secret state in freed memory; found by tests/zeroize_heap.rs), or
  2. a libcrux key API is used outside the wrapper modules that wipe the key (libcrux has no zeroize), or
  3. a source file names a Rust secret-key type from a primitive crate outside the files allowed to, or
  4. a boundary crate (C ABI, PKCS #11 token, OpenSSL provider) does not depend on `zeroize`.
Rules 1-3 cover rust/uvpq and, since 2026-12-29 (assurance Z-3), the three boundary crates as well.
Run: python -I tools/zeroize-gate.py <repo root>. No dependencies beyond the standard library."""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
bad = []
BOUNDARY = ["rust/uvpq-ffi", "rust/uvpq-pkcs11", "rust/uvpq-ossl-provider"]
for toml in ["rust/uvpq/Cargo.toml", "rust/ct-valgrind/Cargo.toml"] + [f"{b}/Cargo.toml" for b in BOUNDARY]:
    text = (root / toml).read_text(encoding="utf-8")
    for crate in ["ml-kem", "ml-dsa", "slh-dsa"]:
        m = re.search(rf"^{re.escape(crate)}\s*=\s*(.+)$", text, re.M)
        if m and '"zeroize"' not in m.group(1):
            bad.append(f"{toml}: {crate} without the zeroize feature")
for b in BOUNDARY:
    if not re.search(r"^zeroize\s*=", (root / b / "Cargo.toml").read_text(encoding="utf-8"), re.M):
        bad.append(f"{b}/Cargo.toml: boundary crate without the zeroize dependency")
wrappers = {"mlkem_backend.rs", "mldsa_backend.rs"}
sources = list((root / "rust/uvpq/src").rglob("*.rs")) + [p for b in BOUNDARY for p in (root / b / "src").rglob("*.rs")]
for src in sources:
    if src.parent.name == "bin":
        continue  # the ACVP wrapper binary drives backends directly by design
    text = src.read_text(encoding="utf-8")
    if src.name not in wrappers and re.search(r"\blibcrux_ml_(kem|dsa)\b", text):
        bad.append(f"{src.relative_to(root)}: libcrux used outside the wiping wrappers")
    if re.search(r"\bml_(kem|dsa)::(DecapsulationKey|ExpandedSigningKey|SigningKey)\b", text):
        bad.append(f"{src.relative_to(root)}: RustCrypto secret-key type used in the library (backend is libcrux)")
for b in bad:
    print("FAIL", b)
print("zeroize gate:", "FAIL" if bad else "PASS")
sys.exit(1 if bad else 0)
