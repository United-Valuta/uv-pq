// UV-PQ .NET binding: the same vectors and checks as the Python, Go, Swift, Dart and JVM bindings.
// Needs the built C ABI library: UVPQ_LIB=<path to libuvpq_ffi.so / uvpq_ffi.dll>. Without it the library checks are
// skipped, unless UVPQ_REQUIRE_LIB=1 (set in CI), in which case a missing library is a failure.
// Run: dotnet run --project dotnet/UvPq.Tests -f net8.0   (Windows also: -f net48)   exit 0 = every check passed
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using UnitedValuta.Pq;

static class Program
{
    static int failures, passes;
    static readonly string Root = FindRoot();

    static int Main()
    {
        Run("frame is u32 big-endian length prefixed", FrameFormat);
        Run("error codes match other bindings", ErrorCodes);
        string? lib = Environment.GetEnvironmentVariable("UVPQ_LIB");
        if (string.IsNullOrEmpty(lib))
        {
            if (Environment.GetEnvironmentVariable("UVPQ_REQUIRE_LIB") == "1")
            {
                Console.WriteLine("FAIL  UVPQ_LIB not set but UVPQ_REQUIRE_LIB=1");
                return 1;
            }
            Console.WriteLine("SKIP  library checks: UVPQ_LIB not set (build rust/uvpq-ffi first)");
        }
        else
        {
            Console.WriteLine("runtime: " + System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription);
            Run("version and self-tests", VersionAndSelfTests);
            Run("KeyPair.Dispose wipes the secret", DisposeWipes);
            Run("TS-made vectors open and verify", TsVectors);
            Run("seal / open / rewrap, all signature suites", SealOpenRewrap);
            Run("long-lived and pure-PQ suites", LongLivedAndPure);
            Run("raw KEM vectors, round trip, implicit rejection", RawKem);
            Run("verify_many and key protection", VerifyManyAndProtection);
        }
        Console.WriteLine($"passed {passes}, failed {failures}");
        return failures == 0 ? 0 : 1;
    }

    // ---- pure ----
    static void FrameFormat()
    {
        Eq(UvPq.Frame(new[] { new byte[] { (byte)'a', (byte)'b' }, Array.Empty<byte>() }), Hx("00000002616200000000"));
    }

    static void ErrorCodes()
    {
        Check(new UvPqException(-7).Code == "NO_KEY", "-7");
        Check(new UvPqException(-15).Code == "BACKEND", "-15");
        Check(new UvPqException(-1234).Code == "UNKNOWN", "-1234");
    }

    // ---- library ----
    static void VersionAndSelfTests()
    {
        Check(UvPq.Version.Contains("not yet externally audited"), "version text: " + UvPq.Version);
        UvPq.SelfTest();
    }

    static void DisposeWipes()
    {
        var k = UvPq.GenerateSigKey();
        var secret = k.Secret;
        Check(secret.Any(b => b != 0), "secret not all zero before");
        k.Dispose();
        Check(secret.All(b => b == 0), "secret zero after Dispose");
    }

    static void TsVectors()
    {
        var v = Json("uvpq-v1-vectors.json");
        var keys = v.GetProperty("keys");
        foreach (var n in new[] { "alice_kem", "bob_kem", "carol_kem", "signer_mldsa65_ed25519", "signer_mldsa87_ed25519" })
        {
            var k = keys.GetProperty(n);
            Eq(UvPq.PublicKey(H(k, "secret_object")), H(k, "public_object"), n);
            Eq(UvPq.KeyId(H(k, "public_object")), H(k, "kid"), n);
        }
        foreach (var s in v.GetProperty("signatures").EnumerateArray())
        {
            string ctx = s.TryGetProperty("verify_context", out var vc) ? vc.GetString()! : s.GetProperty("context").GetString()!;
            var pub = H(keys.GetProperty(s.GetProperty("signer").GetString()!), "public_object");
            Check(UvPq.Verify(pub, ctx, H(s, "message"), H(s, "object")) == s.GetProperty("expect").GetBoolean(), "signature vector");
        }
        var signer = H(keys.GetProperty("signer_mldsa65_ed25519"), "public_object");
        foreach (var e in v.GetProperty("envelopes").EnumerateArray())
        {
            string name = e.GetProperty("name").GetString()!, context = e.GetProperty("context").GetString()!;
            var sk = H(keys.GetProperty(e.GetProperty("open_with").GetString()!), "secret_object");
            var obj = H(e, "object");
            bool signed = e.TryGetProperty("signer", out _);
            if (e.GetProperty("object").GetString()!.Substring(8, 2) == "01") // red team U1b: v1 refused unless asked
                Throws("VERSION", () => UvPq.Open(obj, context, new[] { sk }, new[] { signer }, signed));
            var r = UvPq.Open(obj, context, new[] { sk }, new[] { signer }, signed, allowV1: true);
            Eq(r.Plaintext, H(e, "plaintext"), name);
            Check((r.SignerKid != null) == signed, name + " signer kid");
            Throws("CONTEXT", () => UvPq.Open(obj, "uv-test/wrong", new[] { sk }));
        }
    }

    static void SealOpenRewrap()
    {
        KeyPair alice = UvPq.GenerateKemKey(), bob = UvPq.GenerateKemKey(), carol = UvPq.GenerateKemKey();
        var big = new byte[150000];
        for (int i = 0; i < big.Length; i++) big[i] = (byte)((i * 7 + 3) & 0xFF);
        foreach (var suite in new[] { SigSuite.MlDsa65Ed25519, SigSuite.MlDsa87Ed25519, SigSuite.SlhDsa128sEd25519 })
        {
            var s = UvPq.GenerateSigKey(suite);
            var env = UvPq.Seal(big, "uv-net/file", new[] { alice.Public, bob.Public }, s.Secret);
            var r = UvPq.Open(env, "uv-net/file", new[] { bob.Secret }, new[] { s.Public }, true);
            Eq(r.Plaintext, big, "plaintext");
            Eq(r.SignerKid!, UvPq.KeyId(s.Public), "signer kid");
            Throws("NO_KEY", () => UvPq.Open(env, "uv-net/file", new[] { carol.Secret }, new[] { s.Public }));
            Throws("SIGNER_UNKNOWN", () => UvPq.Open(env, "uv-net/file", new[] { bob.Secret }, Array.Empty<byte[]>()));
            var tampered = (byte[])env.Clone();
            tampered[tampered.Length - 1] ^= 1;
            Throws(null, () => UvPq.Open(tampered, "uv-net/file", new[] { bob.Secret }, new[] { s.Public }));
            var moved = UvPq.Rewrap(env, new[] { alice.Secret }, new[] { carol.Public }, new[] { UvPq.KeyId(alice.Public), UvPq.KeyId(bob.Public) });
            Eq(UvPq.Open(moved, "uv-net/file", new[] { carol.Secret }, new[] { s.Public }).Plaintext, big, "rewrapped");
        }
        var unsignedEnv = UvPq.Seal(B("hi"), "uv-net/msg", new[] { alice.Public });
        Throws("UNSIGNED", () => UvPq.Open(unsignedEnv, "uv-net/msg", new[] { alice.Secret }, null, true));
    }

    static void LongLivedAndPure()
    {
        KeyPair x = UvPq.GenerateKemKey(), l = UvPq.GenerateKemKey(KemSuite.MlKem1024P384), p = UvPq.GenerateKemKey(KemSuite.MlKem1024);
        var backup = B("backup");
        var env = UvPq.Seal(backup, "uv-net/backup", new[] { x.Public, l.Public });
        foreach (var k in new[] { x, l }) Eq(UvPq.Open(env, "uv-net/backup", new[] { k.Secret }).Plaintext, backup, "long-lived");
        // Pure ML-KEM-1024 (0x0003) envelopes cannot be opened through the C ABI yet: POLICY, never a silent success.
        var pure = UvPq.Seal(backup, "uv-net/backup", new[] { p.Public });
        Throws("POLICY", () => UvPq.Open(pure, "uv-net/backup", new[] { p.Secret }));
        var s = UvPq.GenerateSigKey(SigSuite.MlDsa87);
        var m = B("m");
        var sig = UvPq.Sign(s.Secret, "uv-net/cnsa2", m);
        Check(UvPq.VerifyCnsa2(s.Public, "uv-net/cnsa2", m, sig), "cnsa2 valid");
        Check(!UvPq.VerifyCnsa2(s.Public, "uv-net/cnsa2", B("other"), sig), "cnsa2 other message");
        Throws("POLICY", () => UvPq.Verify(s.Public, "uv-net/cnsa2", m, sig)); // default (hybrid) policy refuses pure
        Throws("SUITE", () => UvPq.GenerateKemKey(0x00FF));
        // Opt-in EU strict policy: 0x0103 refused, 0x0101 accepted; default unchanged.
        var e = UvPq.GenerateSigKey(0x0103);
        var esig = UvPq.Sign(e.Secret, "uv-net/eu", m);
        Check(UvPq.Verify(e.Public, "uv-net/eu", m, esig), "0x0103 valid under default");
        Throws("POLICY", () => UvPq.VerifyEuStrict(e.Public, "uv-net/eu", m, esig));
        var h = UvPq.GenerateSigKey(SigSuite.MlDsa65Ed25519);
        Check(UvPq.VerifyEuStrict(h.Public, "uv-net/eu", m, UvPq.Sign(h.Secret, "uv-net/eu", m)), "eu strict accepts 0x0101");
        var ek = UvPq.GenerateKemKey(KemSuite.XWing);
        var eenv = UvPq.Seal(m, "uv-net/eu", new[] { ek.Public }, e.Secret);
        Eq(UvPq.Open(eenv, "uv-net/eu", new[] { ek.Secret }, new[] { e.Public }).Plaintext, m, "default open");
        Throws("POLICY", () => UvPq.Open(eenv, "uv-net/eu", new[] { ek.Secret }, new[] { e.Public }, euStrict: true));
    }

    static void RawKem()
    {
        var xw = Json("xwing-draft11-vector1.json");
        Eq(UvPq.KemPublicFromSeed(KemSuite.XWing, H(xw, "sk")), H(xw, "pk"), "x-wing pk");
        Eq(UvPq.KemDecapsulate(KemSuite.XWing, H(xw, "sk"), H(xw, "ct")), H(xw, "ss"), "x-wing ss");
        foreach (var vec in Json("hpke-pq-05-kem-vectors.json").GetProperty("vectors").EnumerateArray())
        {
            ushort suite = vec.GetProperty("uvpq_kem_suite").GetUInt16();
            var sd = H(vec, "seed");
            Eq(UvPq.KemPublicFromSeed(suite, sd), H(vec, "public_key"), "hpke pk");
            Eq(UvPq.KemDecapsulate(suite, sd, H(vec, "ciphertext")), H(vec, "shared_secret"), "hpke ss");
        }
        foreach (var suite in new[] { KemSuite.XWing, KemSuite.MlKem1024P384 })
        {
            var kp = UvPq.KemGenerateRaw(suite);
            var (ct, ss) = UvPq.KemEncapsulate(suite, kp.Public);
            Eq(UvPq.KemDecapsulate(suite, kp.Secret, ct), ss, "raw round trip");
            var bad = (byte[])ct.Clone();
            bad[0] ^= 1;
            Check(!UvPq.KemDecapsulate(suite, kp.Secret, bad).SequenceEqual(ss), "implicit rejection");
        }
    }

    static void VerifyManyAndProtection()
    {
        KeyPair a = UvPq.GenerateSigKey(), b = UvPq.GenerateSigKey(SigSuite.MlDsa87Ed25519);
        var block = B("block");
        byte[] sa = UvPq.Sign(a.Secret, "uv-net/vote", block), sb = UvPq.Sign(b.Secret, "uv-net/vote", block);
        var res = UvPq.VerifyMany("uv-net/vote", block, new[] { a.Public, b.Public, a.Public }, new[] { sa, sb, sb });
        Check(res.SequenceEqual(new[] { true, true, false }), "verify_many");
        var kek = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var blob = UvPq.ProtectWithKek(a.Secret, kek, "device");
        Eq(UvPq.UnprotectWithKek(blob, kek), a.Secret, "kek round trip");
        Throws(null, () => UvPq.UnprotectWithKek(blob, new byte[32]));
        var pass = B("correct horse");
        var pb = UvPq.ProtectWithPassphrase(a.Secret, pass, memoryKib: 19 * 1024, passes: 2, parallelism: 1);
        Eq(UvPq.UnprotectWithPassphrase(pb, pass), a.Secret, "passphrase round trip");
        Throws(null, () => UvPq.ProtectWithPassphrase(a.Secret, B("x"), memoryKib: 8192, passes: 1, parallelism: 1)); // below the Argon2id floor
    }

    // ---- helpers ----
    static void Run(string name, Action t)
    {
        try { t(); passes++; Console.WriteLine("ok    " + name); }
        catch (Exception e) { failures++; Console.WriteLine($"FAIL  {name}: {e.GetType().Name}: {e.Message}"); }
    }

    static void Check(bool c, string what)
    {
        if (!c) throw new Exception("check failed: " + what);
    }

    static void Eq(byte[] a, byte[] b, string what = "")
    {
        if (!a.SequenceEqual(b)) throw new Exception($"bytes differ: {what}");
    }

    static void Throws(string? code, Action f)
    {
        try { f(); }
        catch (UvPqException e)
        {
            if (code != null && e.Code != code) throw new Exception($"expected {code}, got {e.Code}");
            return;
        }
        throw new Exception($"expected UvPqException {code ?? "(any)"}, none thrown");
    }

    static byte[] B(string s) => System.Text.Encoding.UTF8.GetBytes(s);

    // Convert.FromHexString is not on .NET Framework 4.8.
    static byte[] Hx(string s)
    {
        var o = new byte[s.Length / 2];
        for (int i = 0; i < o.Length; i++) o[i] = Convert.ToByte(s.Substring(2 * i, 2), 16);
        return o;
    }
    static byte[] H(JsonElement e, string prop) => Hx(e.GetProperty(prop).GetString()!);
    static JsonElement Json(string file) => JsonDocument.Parse(File.ReadAllText(Path.Combine(Root, "vectors", file))).RootElement;

    static string FindRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d != null && !File.Exists(Path.Combine(d.FullName, "vectors", "uvpq-v1-vectors.json"))) d = d.Parent;
        return d?.FullName ?? throw new Exception("vectors/ not found above " + AppContext.BaseDirectory);
    }
}
