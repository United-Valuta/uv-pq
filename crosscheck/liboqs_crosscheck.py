"""Cross-implementation check: liboqs 0.16.0 (PQClean/mldsa-native/mlkem-native code)
against OpenSSL 3.5 (used by the UV-PQ TypeScript core).

  generate <liboqs.dll> <out.json>   liboqs produces deterministic cases (seeded RNG)
  verify   <liboqs.dll> <in.json>    liboqs verifies signatures produced by UV-PQ/OpenSSL

No cryptography is implemented here; it only calls liboqs through ctypes.
Run with `python -I`.
"""
import ctypes
import hashlib
import json
import sys

KEM = {"ml_kem_768": (1184, 2400, 1088), "ml_kem_1024": (1568, 3168, 1568)}
SIG = {
    "ml_dsa_65": (1952, 4032, 3309),
    "ml_dsa_87": (2592, 4896, 4627),
    "slh_dsa_pure_sha2_128s": (32, 64, 7856),
}

_rng_state = {"stream": b"", "pos": 0}


def _det(label: bytes, n: int) -> bytes:
    return hashlib.shake_256(b"UVPQ-crosscheck\0" + label).digest(n)


def load(path):
    lib = ctypes.CDLL(path)
    lib.OQS_version.restype = ctypes.c_char_p
    return lib


def set_rng(lib, label: bytes):
    _rng_state["stream"] = _det(label, 4096)
    _rng_state["pos"] = 0


def install_rng(lib):
    proto = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)

    def rng(buf, n):
        p = _rng_state["pos"]
        chunk = _rng_state["stream"][p:p + n]
        if len(chunk) != n:
            raise RuntimeError("rng stream exhausted")
        _rng_state["pos"] = p + n
        ctypes.memmove(buf, chunk, n)

    cb = proto(rng)
    lib.OQS_randombytes_custom_algorithm(cb)
    return cb  # keep alive


def ok(status, what):
    if status != 0:
        raise RuntimeError(f"liboqs {what} failed: {status}")


def generate(lib, out):
    cb = install_rng(lib)
    cases = {"liboqs": lib.OQS_version().decode(), "kem": [], "sig": []}
    for name, (pkn, skn, ctn) in KEM.items():
        for i in range(6):
            dz = _det(f"{name}/dz/{i}".encode(), 64)
            m = _det(f"{name}/m/{i}".encode(), 32)
            pk, sk = ctypes.create_string_buffer(pkn), ctypes.create_string_buffer(skn)
            ct, ss = ctypes.create_string_buffer(ctn), ctypes.create_string_buffer(32)
            ok(getattr(lib, f"OQS_KEM_{name}_keypair_derand")(pk, sk, dz), "keypair_derand")
            ok(getattr(lib, f"OQS_KEM_{name}_encaps_derand")(ct, ss, pk, m), "encaps_derand")
            cases["kem"].append({"alg": name, "dz": dz.hex(), "m": m.hex(), "pk": pk.raw.hex(), "ct": ct.raw.hex(), "ss": ss.raw.hex()})
    for name, (pkn, skn, sgn) in SIG.items():
        for i in range(2 if name.startswith("slh") else 3):
            label = f"{name}/key/{i}".encode()
            set_rng(lib, label)
            pk, sk = ctypes.create_string_buffer(pkn), ctypes.create_string_buffer(skn)
            ok(getattr(lib, f"OQS_SIG_{name}_keypair")(pk, sk), "keypair")
            xi = _det(label, 32)  # ML-DSA KeyGen consumes exactly 32 bytes (xi)
            msg = _det(f"{name}/msg/{i}".encode(), 100 + i)
            ctx = f"UVPQ-crosscheck-{i}".encode()
            sig, siglen = ctypes.create_string_buffer(sgn), ctypes.c_size_t(sgn)
            set_rng(lib, f"{name}/rnd/{i}".encode())
            ok(getattr(lib, f"OQS_SIG_{name}_sign_with_ctx_str")(sig, ctypes.byref(siglen), msg, len(msg), ctx, len(ctx), sk), "sign")
            case = {"alg": name, "pk": pk.raw.hex(), "msg": msg.hex(), "ctx": ctx.hex(), "sig": sig.raw[: siglen.value].hex()}
            if name.startswith("ml_dsa"):
                case["xi"] = xi.hex()
            else:
                case["sk"] = sk.raw.hex()
            cases["sig"].append(case)
    del cb
    with open(out, "w", encoding="utf-8") as f:
        json.dump(cases, f, indent=0)
        f.write("\n")
    print(f"liboqs {cases['liboqs']}: wrote {len(cases['kem'])} KEM and {len(cases['sig'])} signature cases")


def verify(lib, inp):
    with open(inp, encoding="utf-8") as f:
        data = json.load(f)
    bad = 0
    for c in data["sig"]:
        msg, ctx, sig, pk = (bytes.fromhex(c[k]) for k in ("msg", "ctx", "sig", "pk"))
        st = getattr(lib, f"OQS_SIG_{c['alg']}_verify_with_ctx_str")(msg, len(msg), sig, len(sig), ctx, len(ctx), pk)
        good = st == 0
        # A flipped signature byte must be rejected too.
        t = bytearray(sig)
        t[len(t) // 2] ^= 1
        st2 = getattr(lib, f"OQS_SIG_{c['alg']}_verify_with_ctx_str")(msg, len(msg), bytes(t), len(t), ctx, len(ctx), pk)
        if not good or st2 == 0:
            bad += 1
            print("FAIL", c["alg"], good, st2)
    for c in data.get("kem", []):
        name = c["alg"]
        _, skn, _ = KEM[name]
        pk, sk = ctypes.create_string_buffer(KEM[name][0]), ctypes.create_string_buffer(skn)
        ok(getattr(lib, f"OQS_KEM_{name}_keypair_derand")(pk, sk, bytes.fromhex(c["dz"])), "keypair_derand")
        if pk.raw.hex() != c["pk"]:
            bad += 1
            print("FAIL pk", name)
        ss = ctypes.create_string_buffer(32)
        ok(getattr(lib, f"OQS_KEM_{name}_decaps")(ss, bytes.fromhex(c["ct"]), sk), "decaps")
        if ss.raw.hex() != c["ss"]:
            bad += 1
            print("FAIL ss", name)
    n = len(data["sig"]) + len(data.get("kem", []))
    print(f"liboqs {lib.OQS_version().decode()}: {n - bad}/{n} UV-PQ/OpenSSL outputs accepted")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    mode, dll, path = sys.argv[1:4]
    lib = load(dll)
    (generate if mode == "generate" else verify)(lib, path)
