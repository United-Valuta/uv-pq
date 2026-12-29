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


def u32(n: int) -> bytes:
    return n.to_bytes(4, "big")


def field(b: bytes) -> bytes:
    return u32(len(b)) + b


def release_seeds(v, counts):
    """Canonical release objects (src/release.rs) built from the v1 vector keys and signatures."""
    keys = v["keys"]
    slh = keys["signer_slhdsa256s_ed25519"]["public_object"]  # a 0x0104 key: root
    rel = keys["signer_mldsa87_ed25519"]["public_object"]  # a 0x0102 key: release key
    sig_of = {s["signer"]: bytes.fromhex(s["object"]) for s in v["signatures"] if s["expect"]}
    root_set = lambda ver: ('{"format":"uv-release-rootset/1","version":%d,"k":1,"roots":["%s"]}' % (ver, slh)).encode()
    stmt = ('{"format":"uv-release-key/1","releaseKey":"%s","previous":"","issuedAtMs":1800000000000,"reason":"scheduled"}' % rel).encode()
    stmt_prev = ('{"format":"uv-release-key/1","releaseKey":"%s","previous":"%s","issuedAtMs":1800000000001,"reason":"compromise"}' % (rel, rel)).encode()
    content = b"hello"
    manifest = (
        '{"product":"uv-browser","version":"1.1.0","channel":"stable","files":[{"path":"docs/a.txt","size":%d,"sha256":"%s","sha3_512":"%s"}],'
        '"createdAt":"2027-01-01T00:00:00.000Z","sequence":1}' % (len(content), hashlib.sha256(content).hexdigest(), hashlib.sha3_512(content).hexdigest())
    ).encode()
    bundle_key = b"UVRB\x01\x01" + field(stmt) + field(sig_of["signer_mldsa87_ed25519"]) + (1).to_bytes(2, "big") + field(sig_of["signer_slhdsa256s_ed25519"])
    bundle_roots = b"UVRB\x01\x02" + field(root_set(2)) + (1).to_bytes(2, "big") + field(sig_of["signer_slhdsa256s_ed25519"])
    state = (
        '{\n  "format": "uv-release-state/1",\n  "certIssuedAtMs": "1800000000000",\n  "rootSetVersion": 1,\n  "channels": {\n'
        '    "stable": {\n      "sequence": 1,\n      "manifestSha256": "%s"\n    }\n  }\n}\n' % hashlib.sha256(manifest).hexdigest()
    ).encode()
    empty_state = b'{\n  "format": "uv-release-state/1",\n  "certIssuedAtMs": "0",\n  "rootSetVersion": 0,\n  "channels": {}\n}\n'
    for s in [root_set(1), stmt, stmt_prev, manifest, bundle_key, bundle_roots, state, empty_state]:
        put("release_parse", s, counts)


def provenance_seeds(counts):
    p = load("uvpq-provenance-vectors.json")
    signed = [bytes.fromhex(t["signed"]) for t in p["tool_call_session"]]
    for s in signed:
        put("provenance_verify", s, counts)
    put("provenance_verify", b"".join(field(s) for s in signed), counts)  # the whole session log
    put("provenance_verify", bytes.fromhex(p["media"]["signed"]), counts)
    for i in range(4):
        put("provenance_verify", det(f"provenance {i}", 64 + 37 * i), counts)


def frodo_seeds(counts):
    ct_bytes = 21696 + 1568 + 97  # FrodoKEM-1344 (salted) || ML-KEM-1024 || P-384 point = 23361
    for i in range(4):
        put("kem_frodo", det(f"frodo sk {i}", 32) + b"\x01" + det(f"frodo r {i}", 176 + 3 * i), counts)
    put("kem_frodo", det("frodo sk raw", 32) + b"\x00" + det("frodo ct raw", ct_bytes), counts)
    put("kem_frodo", det("frodo sk short", 32) + b"\x00" + det("frodo ct short", 1000), counts)


def rotation_seeds(v, counts):
    keys = v["keys"]
    old, new = (bytes.fromhex(keys[n]["public_object"]) for n in ("alice_kem", "bob_kem"))
    sig = next(bytes.fromhex(s["object"]) for s in v["signatures"] if s["signer"] == "signer_mldsa65_ed25519" and s["expect"])
    tbs = field(old) + field(new) + (1800000000000).to_bytes(8, "big") + (1900000000000).to_bytes(8, "big") + b"\x01"
    put("verify_rotation", b"UVPQ\x01\x30\x01\x01" + tbs + field(sig) + field(b""), counts)
    for reason in range(4):
        for sel in range(3):
            params = (1800000000000).to_bytes(8, "big") + (1900000000000 - reason).to_bytes(8, "big") + bytes([reason, sel])
            put("verify_rotation", params + det(f"rotation {reason} {sel}", 3), counts)


def u16le(b: bytes) -> bytes:
    return len(b).to_bytes(2, "little") + b


def boundary_seeds(v, counts):
    """Seeds for the boundary targets of the 2026-12-29 assurance pass (FZ-1): TLS key shares, C ABI, PKCS #11, provider."""
    for g in range(3):
        put("tls_hybrid_shares", bytes([4 | g]) + det(f"tls share {g}", 64), counts)
        put("tls_hybrid_shares", bytes([g]) + det(f"tls short {g}", 31), counts)
        put("ossl_provider_kem", bytes([g]) + det(f"ossl share {g}", 97), counts)
    env = bytes.fromhex(v["envelopes"][0]["object"])
    for sel in range(12):
        body = env if sel in (4, 5) else det(f"ffi {sel}", 48)
        put("ffi_entry", bytes([sel]) + u16le(body) + u16le(b"uv-test/fuzz") + u16le(det(f"ffi c {sel}", 16)) + u16le(b""), counts)
    # PKCS #11 programs: open a session, generate an ML-KEM / ML-DSA key pair, use it, read attributes
    put("pkcs11_sequence", bytes([0, 0, 6, 2, 2, 0, 1, 0x00, 0, 0, 11, 2, 1, 3, 0, 2, 5, 2, 3, 1, 0x16, 32]), counts)
    put("pkcs11_sequence", bytes([0, 0, 6, 2, 2, 2, 1, 0x00, 2, 0, 7, 2, 0, 0, 0, 3, 3, 9, 2, 3, 1, 2]), counts)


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
    release_seeds(v, counts)
    provenance_seeds(counts)
    for e in v["envelopes"]:
        put("open_stream", bytes.fromhex(e["object"]), counts)
    frodo_seeds(counts)
    rotation_seeds(v, counts)
    boundary_seeds(v, counts)
    for t, n in sorted(counts.items()):
        print(f"{t}: {n} seed(s)")


if __name__ == "__main__":
    main()
