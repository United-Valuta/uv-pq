"""Cross-implementation check: liboqs 0.16.0 (PQClean/mldsa-native/mlkem-native code)
against OpenSSL 3.5 (used by the UV-PQ TypeScript core).

  generate <liboqs.dll> <out.json>   liboqs produces deterministic cases (seeded RNG)
  verify   <liboqs.dll> <in.json>    liboqs verifies signatures produced by UV-PQ/OpenSSL

FrodoKEM-1344-SHAKE (the FrodoKEM component of UV-PQ suite 0x0004, SPEC.md section 3.3), added 2026-12-10:
liboqs 0.16.0 ships two 1344-SHAKE variants. "FrodoKEM-1344-SHAKE" (OQS_KEM_frodokem_1344_shake) is the
salted ISO variant (ct = c1 || c2 || salt, 21 696 B; keygen draws s || seedSE || z = 32 + 64 + 16 B in one
randombytes call, encapsulation draws mu || salt = 32 + 64 B in one call; src/kem/frodokem/external/frodo/kem.c
and frodo1344shake_params.h at tag 0.16.0). "eFrodoKEM-1344-SHAKE" (OQS_KEM_efrodokem_*) is the ephemeral,
unsalted variant (21 632 B) and is never used here. UV-PQ uses the salted one, so the comparison is bit for bit.
The variant is re-checked at run time through OQS_KEM_new: a build that is missing the algorithm or reports a
different ciphertext length gives a SKIP line with the reason, never a pass. liboqs reports keypair/encaps seed
length 0 for FrodoKEM (no *_derand), so randomness is fed through the custom RNG and its consumption is checked.
JSON: frodo_kem: [{alg: "frodokem_1344_shake", kr (s||seedSE||z, 112 B), mu_salt (96 B), pk, sk, ct, ss}]
(kept out of "kem" so ML-KEM-only consumers are unchanged). UV-PQ side: uvpq::frodo1344_mlkem1024_p384::
frodo_component_kat(kr, mu_salt) returns (pk, sk, ct, ss, ss) on the suite's own code path.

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

FRODO = {"frodokem_1344_shake": ("FrodoKEM-1344-SHAKE", 21520, 43088, 21696)}
FRODO_KR, FRODO_MU_SALT = 32 + 64 + 16, 32 + 64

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


def set_rng_exact(data: bytes):
    _rng_state["stream"] = data
    _rng_state["pos"] = 0


class _KemPrefix(ctypes.Structure):
    # Leading fields of struct OQS_KEM (src/kem/kem.h, liboqs 0.16.0); only read, never written.
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("ind_cca", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_ciphertext", ctypes.c_size_t),
        ("length_shared_secret", ctypes.c_size_t),
    ]


def frodo_skip_reason(lib, name):
    """None if this liboqs build has the salted FrodoKEM variant UV-PQ uses, else the reason to skip."""
    method, pkn, skn, ctn = FRODO[name]
    if not hasattr(lib, f"OQS_KEM_{name}_keypair"):
        return f"liboqs build does not export OQS_KEM_{name}_keypair"
    lib.OQS_KEM_alg_is_enabled.argtypes = [ctypes.c_char_p]
    if not lib.OQS_KEM_alg_is_enabled(method.encode()):
        return f"{method} is disabled in this liboqs build"
    lib.OQS_KEM_new.restype = ctypes.POINTER(_KemPrefix)
    lib.OQS_KEM_new.argtypes = [ctypes.c_char_p]
    k = lib.OQS_KEM_new(method.encode())
    if not k:
        return f"OQS_KEM_new({method}) returned NULL"
    got = (k.contents.length_public_key, k.contents.length_secret_key, k.contents.length_ciphertext, k.contents.length_shared_secret)
    lib.OQS_KEM_free.argtypes = [ctypes.c_void_p]
    lib.OQS_KEM_free(ctypes.cast(k, ctypes.c_void_p))
    if got != (pkn, skn, ctn, 32):
        return (f"{method} sizes {got} are not the salted ISO variant {(pkn, skn, ctn, 32)} "
                "(21 632 B ciphertext = eFrodoKEM / pre-ISO FrodoKEM, not comparable with UV-PQ 0x0004)")
    return None


def frodo_run(lib, name, kr, mu_salt):
    """liboqs keygen from kr and encapsulation with mu_salt; checks exactly that much randomness is read."""
    _, pkn, skn, ctn = FRODO[name]
    pk, sk = ctypes.create_string_buffer(pkn), ctypes.create_string_buffer(skn)
    set_rng_exact(kr)
    ok(getattr(lib, f"OQS_KEM_{name}_keypair")(pk, sk), "frodo keypair")
    if _rng_state["pos"] != len(kr):
        raise RuntimeError(f"liboqs {name} keygen read {_rng_state['pos']} random bytes, expected {len(kr)}")
    ct, ss = ctypes.create_string_buffer(ctn), ctypes.create_string_buffer(32)
    set_rng_exact(mu_salt)
    ok(getattr(lib, f"OQS_KEM_{name}_encaps")(ct, ss, pk), "frodo encaps")
    if _rng_state["pos"] != len(mu_salt):
        raise RuntimeError(f"liboqs {name} encaps read {_rng_state['pos']} random bytes, expected {len(mu_salt)}")
    if ct.raw[-64:] != mu_salt[32:]:
        raise RuntimeError(f"liboqs {name}: ciphertext does not end with the salt (not the salted variant)")
    set_rng_exact(b"")  # decapsulation must not need randomness
    return pk.raw, sk.raw, ct.raw, ss.raw


def frodo_decaps(lib, name, ct, sk):
    ss = ctypes.create_string_buffer(32)
    ok(getattr(lib, f"OQS_KEM_{name}_decaps")(ss, ct, sk), "frodo decaps")
    return ss.raw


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
    for name in FRODO:
        why = frodo_skip_reason(lib, name)
        if why:
            print(f"SKIP {name}: {why}")
            continue
        cases.setdefault("frodo_kem", [])
        for i in range(2):
            kr = _det(f"{name}/kr/{i}".encode(), FRODO_KR)
            mu_salt = _det(f"{name}/mu_salt/{i}".encode(), FRODO_MU_SALT)
            pk, sk, ct, ss = frodo_run(lib, name, kr, mu_salt)
            if frodo_decaps(lib, name, ct, sk) != ss:
                raise RuntimeError(f"liboqs {name}: own round trip failed")
            cases["frodo_kem"].append({"alg": name, "kr": kr.hex(), "mu_salt": mu_salt.hex(), "pk": pk.hex(), "sk": sk.hex(), "ct": ct.hex(), "ss": ss.hex()})
    del cb
    with open(out, "w", encoding="utf-8") as f:
        json.dump(cases, f, indent=0)
        f.write("\n")
    print(f"liboqs {cases['liboqs']}: wrote {len(cases['kem'])} KEM, {len(cases['sig'])} signature and "
          f"{len(cases.get('frodo_kem', []))} FrodoKEM cases")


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
    frodo = data.get("frodo_kem", [])
    nf = 0
    if frodo:
        cb = install_rng(lib)
        for name in sorted({c["alg"] for c in frodo}):
            why = frodo_skip_reason(lib, name) if name in FRODO else f"unknown algorithm {name}"
            if why:
                print(f"SKIP {name}: {why}")
                continue
            for c in (c for c in frodo if c["alg"] == name):
                nf += 1
                kr, mu_salt, ct, sk = (bytes.fromhex(c[k]) for k in ("kr", "mu_salt", "ct", "sk"))
                pk2, sk2, ct2, ss2 = frodo_run(lib, name, kr, mu_salt)
                fails = [f for f, same in (("pk", pk2.hex() == c["pk"]), ("sk", sk2 == sk), ("ct", ct2 == ct), ("ss", ss2.hex() == c["ss"])) if not same]
                if frodo_decaps(lib, name, ct, sk2).hex() != c["ss"]:
                    fails.append("decaps(ct)")
                t = bytearray(ct)
                t[len(t) // 2] ^= 1
                if frodo_decaps(lib, name, bytes(t), sk2).hex() == c["ss"]:
                    fails.append("tampered ct gave the same ss (no implicit rejection)")
                if fails:
                    bad += 1
                    print("FAIL", name, ", ".join(fails))
        del cb
    n = len(data["sig"]) + len(data.get("kem", [])) + nf
    print(f"liboqs {lib.OQS_version().decode()}: {n - bad}/{n} UV-PQ/OpenSSL outputs accepted")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    mode, dll, path = sys.argv[1:4]
    lib = load(dll)
    (generate if mode == "generate" else verify)(lib, path)
