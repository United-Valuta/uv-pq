"""Writes the seed corpus for rust/fuzz (one directory per target) from the shared vectors.

Deterministic: the same vectors give the same files (names = SHA-256 of the content, as libFuzzer does).
    python -I tools/make-fuzz-corpus.py
"""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1])
VEC = ROOT / "vectors"
OUT = ROOT / "rust" / "fuzz" / "corpus"


def load(name):
    return json.loads((VEC / name).read_text())


def put(target, data: bytes, counts):
    d = OUT / target
    d.mkdir(parents=True, exist_ok=True)
    (d / hashlib.sha256(data).hexdigest()[:40]).write_bytes(data)
    counts[target] = counts.get(target, 0) + 1


def det(label: str, n: int) -> bytes:
    return hashlib.shake_256(b"UVPQ-fuzz-seed " + label.encode()).digest(n)


def main():
    counts = {}
    v = load("uvpq-v1-vectors.json")
    for e in v["envelopes"]:
        put("open_envelope", bytes.fromhex(e["object"]), counts)
    for s in v["signatures"]:
        msg = bytes.fromhex(s["message"])[:255]
        put("verify_signature", bytes([len(msg)]) + msg + bytes.fromhex(s["object"]), counts)
    for k in v["keys"].values():
        put("decode_keys", bytes.fromhex(k["public_object"]), counts)
        put("decode_keys", bytes.fromhex(k["secret_object"]), counts)
    for name in ["uvpq-pure-pq-vectors.json", "uvpq-keycommit-vectors.json", "uvpq-hwwrap-vectors.json"]:
        p = VEC / name
        if not p.exists():
            continue
        text = p.read_text()
        # Any hex string that starts with the UV-PQ magic "UVPQ" (55565051) is an object worth seeding.
        for tok in set(t.strip('",[]{} \n') for t in text.split()):
            if tok.startswith("55565051") and len(tok) % 2 == 0:
                b = bytes.fromhex(tok)
                put("decode_keys", b, counts)
                put("open_envelope", b, counts)
                put("unprotect_key", b, counts)
    xw = load("xwing-draft11-vector1.json")
    put("kem_raw", bytes.fromhex(xw["sk"]) + bytes.fromhex(xw["ct"]), counts)
    for h in load("hpke-pq-05-kem-vectors.json")["vectors"]:
        put("kem_raw", bytes.fromhex(h["seed"])[:32] + bytes.fromhex(h["ciphertext"]), counts)
    for i in range(8):
        put("diff_mlkem", det(f"mlkem {i}", 96 + i * 17), counts)
        put("diff_mldsa", det(f"mldsa {i}", 64) + bytes([i * 3]) + det(f"mldsa ctx+msg {i}", 40 + i * 11), counts)
    put("unprotect_key", b"", counts)
    for t, n in sorted(counts.items()):
        print(f"{t}: {n} seed(s)")


if __name__ == "__main__":
    main()
