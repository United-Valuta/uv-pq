"""Cross-implementation check through the `openssl` command line (OpenSSL >= 3.5).

  produce <out.json>   the CLI makes ML-KEM-768/1024 cases (keygen from seed, encapsulation)
                       and ML-DSA-65/87 cases (keygen from xi, signing with a context string)
  verify  <in.json>    the CLI re-derives each ML-KEM key from d||z, compares pk, decapsulates
                       ct; and verifies each ML-DSA signature (plus a tampered copy)

Same JSON shape as vectors/liboqs-0.16.0-crosscheck.json. Raw primitives only, not the UV-PQ
envelope format. No cryptography is implemented here; it only runs the openssl binary.
Run with `python3 -I`. Exit 1 on any mismatch.
"""
import json
import os
import subprocess
import sys
import tempfile

KEM = {"ml_kem_768": ("ML-KEM-768", 1184), "ml_kem_1024": ("ML-KEM-1024", 1568)}
SIG = {"ml_dsa_65": ("ML-DSA-65", 1952), "ml_dsa_87": ("ML-DSA-87", 2592)}


def ossl(*args, ok=True):
    r = subprocess.run(["openssl", *args], capture_output=True)
    if ok and r.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
    return r


def keygen(d, alg, seed_hex):
    path = os.path.join(d, "k.pem")
    ossl("genpkey", "-algorithm", alg, "-pkeyopt", f"hexseed:{seed_hex}", "-out", path)
    return path


def raw_pub(d, key, n):
    der = os.path.join(d, "pub.der")
    ossl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", der)
    with open(der, "rb") as f:
        b = f.read()
    return b[-n:], b[:-n]  # raw key, SPKI header (fixed per algorithm)


def rd(p):
    with open(p, "rb") as f:
        return f.read()


def wr(p, b):
    with open(p, "wb") as f:
        f.write(b)


def produce(out):
    cases = {"producer": ossl("version").stdout.decode().strip() + " (CLI)", "kem": [], "sig": []}
    with tempfile.TemporaryDirectory() as d:
        for name, (alg, n) in KEM.items():
            for _ in range(4):
                dz = os.urandom(64).hex()
                k = keygen(d, alg, dz)
                pk, _ = raw_pub(d, k, n)
                ct, ss = os.path.join(d, "ct"), os.path.join(d, "ss")
                ossl("pkeyutl", "-encap", "-inkey", k, "-out", ct, "-secret", ss)
                cases["kem"].append({"alg": name, "dz": dz, "pk": pk.hex(), "ct": rd(ct).hex(), "ss": rd(ss).hex()})
        for name, (alg, n) in SIG.items():
            for i in range(3):
                xi = os.urandom(32).hex()
                k = keygen(d, alg, xi)
                pk, _ = raw_pub(d, k, n)
                msg, sig = os.urandom(50 + i), os.path.join(d, "sig")
                ctx = f"UVPQ-openssl-cli-{i}"
                wr(os.path.join(d, "msg"), msg)
                ossl("pkeyutl", "-sign", "-inkey", k, "-rawin", "-in", os.path.join(d, "msg"), "-out", sig,
                     "-pkeyopt", f"context-string:{ctx}")
                cases["sig"].append({"alg": name, "xi": xi, "pk": pk.hex(), "msg": msg.hex(),
                                     "ctx": ctx.encode().hex(), "sig": rd(sig).hex()})
    with open(out, "w", encoding="utf-8") as f:
        json.dump(cases, f)
    print(f"{cases['producer']}: wrote {len(cases['kem'])} KEM and {len(cases['sig'])} signature cases")


def verify(inp):
    with open(inp, encoding="utf-8") as f:
        data = json.load(f)
    n = bad = 0
    with tempfile.TemporaryDirectory() as d:
        for c in data.get("kem", []):
            if c["alg"] not in KEM:
                continue
            n += 1
            alg, size = KEM[c["alg"]]
            k = keygen(d, alg, c["dz"])
            pk, _ = raw_pub(d, k, size)
            ct, ss = os.path.join(d, "ct"), os.path.join(d, "ss")
            wr(ct, bytes.fromhex(c["ct"]))
            ossl("pkeyutl", "-decap", "-inkey", k, "-in", ct, "-secret", ss)
            errs = []
            if pk.hex() != c["pk"]:
                errs.append("keygen(d||z): pk differs")
            if rd(ss).hex() != c["ss"]:
                errs.append("decaps: ss differs")
            if errs:
                bad += 1
                print("FAIL", c["alg"], "; ".join(errs))
        for c in data.get("sig", []):
            if c["alg"] not in SIG:
                continue
            n += 1
            alg, size = SIG[c["alg"]]
            # SPKI header for this algorithm, taken from a throwaway CLI key.
            _, hdr = raw_pub(d, keygen(d, alg, os.urandom(32).hex()), size)
            pub = os.path.join(d, "pk.der")
            wr(pub, hdr + bytes.fromhex(c["pk"]))
            wr(os.path.join(d, "msg"), bytes.fromhex(c["msg"]))
            ctx = bytes.fromhex(c["ctx"]).decode()  # UV/liboqs test contexts are ASCII

            def check(sig):
                wr(os.path.join(d, "sig"), sig)
                return ossl("pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", pub, "-rawin",
                            "-in", os.path.join(d, "msg"), "-sigfile", os.path.join(d, "sig"),
                            "-pkeyopt", f"context-string:{ctx}", ok=False).returncode == 0

            s = bytearray(bytes.fromhex(c["sig"]))
            good = check(bytes(s))
            s[len(s) // 2] ^= 1
            if not good or check(bytes(s)):
                bad += 1
                print("FAIL", c["alg"], "valid accepted:", good)
    ver = ossl("version").stdout.decode().strip()
    print(f"{ver} (CLI) verified {inp} (producer {data.get('producer', data.get('liboqs', 'unknown'))}): {n - bad}/{n} cases agree")
    sys.exit(1 if bad or n == 0 else 0)


if __name__ == "__main__":
    mode, path = sys.argv[1:3]
    (produce if mode == "produce" else verify)(path)
