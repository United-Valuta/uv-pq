"""UV-PQ Python binding: the same vectors and checks as the Dart and JVM bindings (stdlib unittest).

Needs the built C ABI library: UVPQ_LIB=<path to libuvpq_ffi.so / uvpq_ffi.dll>. Without it the library tests are
skipped, unless UVPQ_REQUIRE_LIB=1 (set in CI), in which case a missing library is a failure.
"""
import json
import os
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from uvpq import KemSuite, SigSuite, UvPq, UvPqError, frame  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
V = json.loads((ROOT / "vectors" / "uvpq-v1-vectors.json").read_text())
hx = bytes.fromhex


def lib():
    path = os.environ.get("UVPQ_LIB")
    if not path:
        if os.environ.get("UVPQ_REQUIRE_LIB") == "1":
            raise AssertionError("UVPQ_LIB not set but UVPQ_REQUIRE_LIB=1")
        raise unittest.SkipTest("UVPQ_LIB not set (build rust/uvpq-ffi first)")
    return UvPq(path)


class Pure(unittest.TestCase):
    def test_frame_is_u32_big_endian_length_prefixed(self):
        self.assertEqual(frame([b"ab", b""]), b"\x00\x00\x00\x02ab\x00\x00\x00\x00")

    def test_error_codes_match_other_bindings(self):
        self.assertEqual(UvPqError(-7).code, "NO_KEY")
        self.assertEqual(UvPqError(-15).code, "BACKEND")
        self.assertEqual(UvPqError(-1234).code, "UNKNOWN")


class Library(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.uv = lib()

    def key(self, n):
        return V["keys"][n]

    def test_version_and_self_tests(self):
        self.assertIn("not yet externally audited", self.uv.version)
        self.uv.selftest()

    def test_ts_made_vectors_open_and_verify(self):
        for n in ["alice_kem", "bob_kem", "carol_kem", "signer_mldsa65_ed25519", "signer_mldsa87_ed25519"]:
            k = self.key(n)
            self.assertEqual(self.uv.public_key(hx(k["secret_object"])), hx(k["public_object"]), n)
            self.assertEqual(self.uv.key_id(hx(k["public_object"])), hx(k["kid"]), n)
        for s in V["signatures"]:
            ctx = s.get("verify_context", s["context"])
            self.assertEqual(self.uv.verify(hx(self.key(s["signer"])["public_object"]), ctx, hx(s["message"]), hx(s["object"])), s["expect"])
        signer = hx(self.key("signer_mldsa65_ed25519")["public_object"])
        for e in V["envelopes"]:
            sk = hx(self.key(e["open_with"])["secret_object"])
            if e["object"][8:10] == "01":  # red team U1b: a v1 envelope is refused unless asked (v2 opens either way)
                with self.assertRaises(UvPqError) as v1:
                    self.uv.open(hx(e["object"]), e["context"], [sk], signers=[signer], require_signature="signer" in e)
                self.assertEqual(v1.exception.code, "VERSION")
            r = self.uv.open(hx(e["object"]), e["context"], [sk], signers=[signer], require_signature="signer" in e, allow_v1=True)
            self.assertEqual(r.plaintext, hx(e["plaintext"]), e["name"])
            self.assertEqual(r.signer_kid is not None, "signer" in e)
            with self.assertRaises(UvPqError) as c:
                self.uv.open(hx(e["object"]), "uv-test/wrong", [sk])
            self.assertEqual(c.exception.code, "CONTEXT")

    def test_seal_open_rewrap_all_signature_suites(self):
        uv = self.uv
        alice, bob, carol = uv.generate_kem_key(), uv.generate_kem_key(), uv.generate_kem_key()
        big = bytes((i * 7 + 3) & 0xFF for i in range(150000))
        for suite in [SigSuite.MLDSA65_ED25519, SigSuite.MLDSA87_ED25519, SigSuite.SLHDSA128S_ED25519]:
            s = uv.generate_sig_key(suite)
            env = uv.seal(big, "uv-py/file", [alice.public, bob.public], signer=s.secret)
            r = uv.open(env, "uv-py/file", [bob.secret], signers=[s.public], require_signature=True)
            self.assertEqual(r.plaintext, big)
            self.assertEqual(r.signer_kid, uv.key_id(s.public))
            for keys, signers, code in [([carol.secret], [s.public], "NO_KEY"), ([bob.secret], [], "SIGNER_UNKNOWN")]:
                with self.assertRaises(UvPqError) as c:
                    uv.open(env, "uv-py/file", keys, signers=signers)
                self.assertEqual(c.exception.code, code)
            tampered = env[:-1] + bytes([env[-1] ^ 1])
            with self.assertRaises(UvPqError):
                uv.open(tampered, "uv-py/file", [bob.secret], signers=[s.public])
            moved = uv.rewrap(env, [alice.secret], add=[carol.public], remove_kids=[uv.key_id(alice.public), uv.key_id(bob.public)])
            self.assertEqual(uv.open(moved, "uv-py/file", [carol.secret], signers=[s.public]).plaintext, big)
        unsigned = uv.seal(b"hi", "uv-py/msg", [alice.public])
        with self.assertRaises(UvPqError) as c:
            uv.open(unsigned, "uv-py/msg", [alice.secret], require_signature=True)
        self.assertEqual(c.exception.code, "UNSIGNED")

    def test_long_lived_and_pure_pq_suites(self):
        uv = self.uv
        x, l, p = uv.generate_kem_key(), uv.generate_kem_key(KemSuite.MLKEM1024_P384), uv.generate_kem_key(KemSuite.MLKEM1024)
        env = uv.seal(b"backup", "uv-py/backup", [x.public, l.public])
        for k in (x, l):
            self.assertEqual(uv.open(env, "uv-py/backup", [k.secret]).plaintext, b"backup")
        # Pure ML-KEM-1024 (0x0003) envelopes cannot be opened through the C ABI yet (CHANGELOG): the default policy
        # refuses the suite, so the error is POLICY, never a silent success.
        pure = uv.seal(b"backup", "uv-py/backup", [p.public])
        with self.assertRaises(UvPqError) as c:
            uv.open(pure, "uv-py/backup", [p.secret])
        self.assertEqual(c.exception.code, "POLICY")
        s = uv.generate_sig_key(SigSuite.MLDSA87)
        sig = uv.sign(s.secret, "uv-py/cnsa2", b"m")
        self.assertTrue(uv.verify_cnsa2(s.public, "uv-py/cnsa2", b"m", sig))
        self.assertFalse(uv.verify_cnsa2(s.public, "uv-py/cnsa2", b"other", sig))
        with self.assertRaises(UvPqError) as c:  # the default (hybrid) policy refuses the pure suite
            uv.verify(s.public, "uv-py/cnsa2", b"m", sig)
        self.assertEqual(c.exception.code, "POLICY")
        with self.assertRaises(UvPqError) as c:
            uv.generate_kem_key(0x00FF)
        self.assertEqual(c.exception.code, "SUITE")

    def test_eu_strict_policy_refuses_slhdsa128s(self):
        uv = self.uv
        s = uv.generate_sig_key(0x0103)
        sig = uv.sign(s.secret, "uv-py/eu", b"m")
        self.assertTrue(uv.verify(s.public, "uv-py/eu", b"m", sig))
        with self.assertRaises(UvPqError) as c:
            uv.verify_eu_strict(s.public, "uv-py/eu", b"m", sig)
        self.assertEqual(c.exception.code, "POLICY")
        h = uv.generate_sig_key(SigSuite.MLDSA65_ED25519)
        self.assertTrue(uv.verify_eu_strict(h.public, "uv-py/eu", b"m", uv.sign(h.secret, "uv-py/eu", b"m")))
        k = uv.generate_kem_key()
        env = uv.seal(b"eu", "uv-py/eu", [k.public], signer=s.secret)
        self.assertEqual(uv.open(env, "uv-py/eu", [k.secret], [s.public]).plaintext, b"eu")
        with self.assertRaises(UvPqError) as c:
            uv.open(env, "uv-py/eu", [k.secret], [s.public], eu_strict=True)
        self.assertEqual(c.exception.code, "POLICY")

    def test_raw_kem_vectors_roundtrip_and_implicit_rejection(self):
        uv = self.uv
        xw = json.loads((ROOT / "vectors" / "xwing-draft11-vector1.json").read_text())
        self.assertEqual(uv.kem_public_from_seed(KemSuite.XWING, hx(xw["sk"])), hx(xw["pk"]))
        self.assertEqual(uv.kem_decapsulate(KemSuite.XWING, hx(xw["sk"]), hx(xw["ct"])), hx(xw["ss"]))
        hp = json.loads((ROOT / "vectors" / "hpke-pq-05-kem-vectors.json").read_text())
        for v in hp["vectors"]:
            sd = hx(v["seed"])
            self.assertEqual(uv.kem_public_from_seed(v["uvpq_kem_suite"], sd), hx(v["public_key"]))
            self.assertEqual(uv.kem_decapsulate(v["uvpq_kem_suite"], sd, hx(v["ciphertext"])), hx(v["shared_secret"]))
        for suite in (KemSuite.XWING, KemSuite.MLKEM1024_P384):
            kp = uv.kem_generate_raw(suite)
            ct, ss = uv.kem_encapsulate(suite, kp.public)
            self.assertEqual(uv.kem_decapsulate(suite, kp.secret, ct), ss)
            self.assertNotEqual(uv.kem_decapsulate(suite, kp.secret, bytes([ct[0] ^ 1]) + ct[1:]), ss)

    def test_verify_many_and_key_protection(self):
        uv = self.uv
        a, b = uv.generate_sig_key(), uv.generate_sig_key(SigSuite.MLDSA87_ED25519)
        sa, sb = uv.sign(a.secret, "uv-py/vote", b"block"), uv.sign(b.secret, "uv-py/vote", b"block")
        self.assertEqual(uv.verify_many("uv-py/vote", b"block", [a.public, b.public, a.public], [sa, sb, sb]), [True, True, False])
        kek = bytes(range(32))
        blob = uv.protect_with_kek(a.secret, kek, "device")
        self.assertEqual(uv.unprotect_with_kek(blob, kek), a.secret)
        with self.assertRaises(UvPqError):
            uv.unprotect_with_kek(blob, bytes(32))
        pb = uv.protect_with_passphrase(a.secret, b"correct horse", memory_kib=19 * 1024, passes=2, parallelism=1)
        self.assertEqual(uv.unprotect_with_passphrase(pb, b"correct horse"), a.secret)
        with self.assertRaises(UvPqError):  # below the Argon2id floor (19 MiB, 2 passes) is refused
            uv.protect_with_passphrase(a.secret, b"x", memory_kib=8192, passes=1, parallelism=1)


if __name__ == "__main__":
    unittest.main()
