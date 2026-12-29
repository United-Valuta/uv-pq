"""UV-PQ for Python: ctypes over the Rust core's C ABI (rust/uvpq-ffi/include/uvpq.h).

Built on NIST FIPS 203/204/205, hybrid by default. Not yet externally audited. Standard library only.
Every call first runs the module's power-on self-tests (once per process, SELF_TESTS.md).
"""
from __future__ import annotations

import ctypes as C
import os
import struct
import sys
from dataclasses import dataclass
from typing import Optional, Sequence

__all__ = ["UvPq", "UvPqError", "KeyPair", "Opened", "KemSuite", "SigSuite", "frame"]

_CODES = {
    -1: "ENCODE", -2: "DECODE", -3: "VERSION", -4: "SUITE", -5: "POLICY", -6: "CONTEXT", -7: "NO_KEY",
    -8: "AUTH", -9: "TRUNCATED", -10: "UNSIGNED", -11: "SIGNER_UNKNOWN", -12: "BAD_SIGNATURE", -13: "KEY",
    -14: "KEM", -15: "BACKEND", -20: "NULL", -99: "PANIC",
}


class KemSuite:
    XWING = 0x0001
    MLKEM1024_P384 = 0x0002
    MLKEM1024 = 0x0003  # pure ML-KEM-1024, opt-in (CNSA 2.0 end state)


class SigSuite:
    MLDSA65_ED25519 = 0x0101
    MLDSA87_ED25519 = 0x0102
    SLHDSA128S_ED25519 = 0x0103
    SLHDSA256S_ED25519 = 0x0104
    MLDSA87 = 0x0105  # pure ML-DSA-87, opt-in


class UvPqError(Exception):
    """A UV-PQ error; `code` matches the TS / Rust / Dart / JVM codes."""

    def __init__(self, status: int):
        self.status = status
        self.code = _CODES.get(status, "UNKNOWN")
        super().__init__(f"UV-PQ error {self.code} ({status})")


@dataclass(frozen=True)
class KeyPair:
    secret: bytes
    public: bytes


@dataclass(frozen=True)
class Opened:
    plaintext: bytes
    signer_kid: Optional[bytes]


class _Buf(C.Structure):
    _fields_ = [("ptr", C.POINTER(C.c_uint8)), ("len", C.c_size_t)]


def frame(items: Sequence[bytes]) -> bytes:
    """Framed list as the C ABI expects: u32 big-endian length || bytes, per item."""
    return b"".join(struct.pack(">I", len(i)) + bytes(i) for i in items)


def _default_name() -> str:
    if sys.platform.startswith("win"):
        return "uvpq_ffi.dll"
    if sys.platform == "darwin":
        return "libuvpq_ffi.dylib"
    return "libuvpq_ffi.so"


_P = C.c_char_p  # used for byte pointers (ctypes passes bytes objects without copying)
_N = C.c_size_t
_B = C.POINTER(_Buf)
_I = C.c_int32
_U16 = C.c_uint16

_SIGNATURES = {
    "uvpq_version": ([], C.c_char_p),
    "uvpq_selftest": ([], _I),
    "uvpq_buf_free": ([_B], None),
    "uvpq_kem_generate_suite": ([_U16, _B, _B], _I),
    "uvpq_sig_generate": ([_U16, _B, _B], _I),
    "uvpq_kem_generate_raw": ([_U16, _B, _B], _I),
    "uvpq_kem_generate_derand": ([_U16, _P, _N, _B], _I),
    "uvpq_kem_encapsulate": ([_U16, _P, _N, _B, C.POINTER(C.c_uint8)], _I),
    "uvpq_kem_decapsulate": ([_U16, _P, _N, _P, _N, C.POINTER(C.c_uint8)], _I),
    "uvpq_public_key": ([_P, _N, _B], _I),
    "uvpq_key_id": ([_P, _N, C.POINTER(C.c_uint8)], _I),
    "uvpq_seal": ([_P, _N, _P, _N, _P, _N, _P, _N, _B], _I),
    "uvpq_open": ([_P, _N, _P, _N, _P, _N, _P, _N, _I, _B, C.POINTER(C.c_uint8)], _I),
    "uvpq_rewrap": ([_P, _N, _P, _N, _P, _N, _P, _N, _B], _I),
    "uvpq_sign": ([_P, _N, _P, _N, _P, _N, _B], _I),
    "uvpq_verify": ([_P, _N, _P, _N, _P, _N, _P, _N], _I),
    "uvpq_verify_cnsa2": ([_P, _N, _P, _N, _P, _N, _P, _N], _I),
    "uvpq_verify_eu_strict": ([_P, _N, _P, _N, _P, _N, _P, _N], _I),
    "uvpq_verify_many": ([_P, _N, _P, _N, _P, _N, _P, _N, _B], _I),
    "uvpq_protect_kek": ([_P, _N, _P, _P, _N, _B], _I),
    "uvpq_unprotect_kek": ([_P, _N, _P, _B], _I),
    "uvpq_protect_passphrase": ([_P, _N, _P, _N, C.c_uint32, C.c_uint32, C.c_uint32, _P, _N, _B], _I),
    "uvpq_unprotect_passphrase": ([_P, _N, _P, _N, _B], _I),
}


class UvPq:
    """Loaded UV-PQ library. `UvPq(path)` or `UvPq()` (env UVPQ_LIB, else the platform default name)."""

    def __init__(self, path: Optional[str] = None):
        self._l = C.CDLL(path or os.environ.get("UVPQ_LIB") or _default_name())
        for name, (args, res) in _SIGNATURES.items():
            f = getattr(self._l, name)
            f.argtypes = args
            f.restype = res

    # ---- internals ----
    def _take(self, b: _Buf) -> bytes:
        try:
            return C.string_at(b.ptr, b.len) if b.len else b""
        finally:
            self._l.uvpq_buf_free(C.byref(b))

    @staticmethod
    def _ok(r: int) -> None:
        if r != 0:
            raise UvPqError(r)

    def _out(self, fn, *args) -> bytes:
        b = _Buf()
        self._ok(fn(*args, C.byref(b)))
        return self._take(b)

    def _pair(self, fn, *args) -> KeyPair:
        s, p = _Buf(), _Buf()
        r = fn(*args, C.byref(s), C.byref(p))
        sec, pub = self._take(s), self._take(p)
        self._ok(r)
        return KeyPair(sec, pub)

    # ---- API ----
    @property
    def version(self) -> str:
        return self._l.uvpq_version().decode()

    def selftest(self) -> None:
        """Run the power-on known-answer tests again; raises BACKEND if one fails."""
        self._ok(self._l.uvpq_selftest())

    def generate_kem_key(self, suite: int = KemSuite.XWING) -> KeyPair:
        return self._pair(self._l.uvpq_kem_generate_suite, suite)

    def generate_sig_key(self, suite: int = SigSuite.MLDSA65_ED25519) -> KeyPair:
        return self._pair(self._l.uvpq_sig_generate, suite)

    def public_key(self, secret: bytes) -> bytes:
        return self._out(self._l.uvpq_public_key, secret, len(secret))

    def key_id(self, public: bytes) -> bytes:
        out = (C.c_uint8 * 16)()
        self._ok(self._l.uvpq_key_id(public, len(public), out))
        return bytes(out)

    def seal(self, plaintext: bytes, context: str, recipients: Sequence[bytes], signer: Optional[bytes] = None) -> bytes:
        ctx, rec, s = context.encode(), frame(recipients), signer or b""
        return self._out(self._l.uvpq_seal, plaintext, len(plaintext), ctx, len(ctx), rec, len(rec), s, len(s))

    def open(self, envelope: bytes, context: str, keys: Sequence[bytes], signers: Sequence[bytes] = (),
             require_signature: Optional[bool] = None, allow_v1: bool = False, eu_strict: bool = False) -> Opened:
        ctx, ks, ss = context.encode(), frame(keys), frame(signers)
        req = 0 if require_signature is None else (1 if require_signature else 2)
        if allow_v1:  # legacy v1 is not key-committing; refused unless asked (red team U1b)
            req |= 4
        if eu_strict:  # opt-in EU strict policy (UVPQ_OPEN_EU_STRICT)
            req |= 8
        kid = (C.c_uint8 * 16)()
        b = _Buf()
        r = self._l.uvpq_open(envelope, len(envelope), ctx, len(ctx), ks, len(ks), ss, len(ss), req, C.byref(b), kid)
        pt = self._take(b)
        self._ok(r)
        k = bytes(kid)
        return Opened(pt, None if k == bytes(16) else k)

    def rewrap(self, envelope: bytes, keys: Sequence[bytes], add: Sequence[bytes] = (), remove_kids: Sequence[bytes] = ()) -> bytes:
        ks, ad, rm = frame(keys), frame(add), b"".join(remove_kids)
        return self._out(self._l.uvpq_rewrap, envelope, len(envelope), ks, len(ks), ad, len(ad), rm, len(rm))

    def sign(self, secret: bytes, context: str, message: bytes) -> bytes:
        ctx = context.encode()
        return self._out(self._l.uvpq_sign, secret, len(secret), ctx, len(ctx), message, len(message))

    def verify(self, public: bytes, context: str, message: bytes, signature: bytes) -> bool:
        """Default policy (hybrid suites). True / False; errors (bad context, policy) raise."""
        return self._verify(self._l.uvpq_verify, public, context, message, signature)

    def verify_cnsa2(self, public: bytes, context: str, message: bytes, signature: bytes) -> bool:
        """CNSA 2.0 policy: accepts only the pure ML-DSA-87 suite (0x0105)."""
        return self._verify(self._l.uvpq_verify_cnsa2, public, context, message, signature)

    def verify_eu_strict(self, public: bytes, context: str, message: bytes, signature: bytes) -> bool:
        """EU strict policy (opt-in, docs/EU_PROFILE.md): only 0x0101, 0x0102, 0x0104; 0x0103 and 0x0105 are refused with POLICY."""
        return self._verify(self._l.uvpq_verify_eu_strict, public, context, message, signature)

    def _verify(self, fn, public, context, message, signature) -> bool:
        ctx = context.encode()
        r = fn(public, len(public), ctx, len(ctx), message, len(message), signature, len(signature))
        if r < 0:
            raise UvPqError(r)
        return r == 1

    def verify_many(self, context: str, message: bytes, publics: Sequence[bytes], signatures: Sequence[bytes]) -> list[bool]:
        ctx, fp, fs = context.encode(), frame(publics), frame(signatures)
        out = self._out(self._l.uvpq_verify_many, ctx, len(ctx), message, len(message), fp, len(fp), fs, len(fs))
        return [b == 1 for b in out]

    def kem_generate_raw(self, suite: int) -> KeyPair:
        return self._pair(self._l.uvpq_kem_generate_raw, suite)

    def kem_public_from_seed(self, suite: int, seed: bytes) -> bytes:
        return self._out(self._l.uvpq_kem_generate_derand, suite, seed, len(seed))

    def kem_encapsulate(self, suite: int, public: bytes) -> tuple[bytes, bytes]:
        ss = (C.c_uint8 * 32)()
        b = _Buf()
        try:
            self._ok(self._l.uvpq_kem_encapsulate(suite, public, len(public), C.byref(b), ss))
            return self._take(b), bytes(ss)
        finally:
            C.memset(ss, 0, 32)  # assurance B-1: wipe the native copy of the shared secret

    def kem_decapsulate(self, suite: int, seed: bytes, ciphertext: bytes) -> bytes:
        ss = (C.c_uint8 * 32)()
        try:
            self._ok(self._l.uvpq_kem_decapsulate(suite, seed, len(seed), ciphertext, len(ciphertext), ss))
            return bytes(ss)
        finally:
            C.memset(ss, 0, 32)  # assurance B-1

    def protect_with_kek(self, secret: bytes, kek: bytes, label: str = "") -> bytes:
        if len(kek) != 32:
            raise UvPqError(-13)
        lb = label.encode()
        return self._out(self._l.uvpq_protect_kek, secret, len(secret), kek, lb, len(lb))

    def unprotect_with_kek(self, blob: bytes, kek: bytes) -> bytes:
        if len(kek) != 32:
            raise UvPqError(-13)
        return self._out(self._l.uvpq_unprotect_kek, blob, len(blob), kek)

    def protect_with_passphrase(self, secret: bytes, passphrase: bytes, label: str = "",
                                memory_kib: int = 0, passes: int = 0, parallelism: int = 0) -> bytes:
        lb = label.encode()
        return self._out(self._l.uvpq_protect_passphrase, secret, len(secret), passphrase, len(passphrase),
                         memory_kib, passes, parallelism, lb, len(lb))

    def unprotect_with_passphrase(self, blob: bytes, passphrase: bytes) -> bytes:
        return self._out(self._l.uvpq_unprotect_passphrase, blob, len(blob), passphrase, len(passphrase))
