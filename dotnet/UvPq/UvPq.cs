// UV-PQ for .NET: P/Invoke over the Rust core's C ABI (rust/uvpq-ffi/include/uvpq.h).
// Built on NIST FIPS 203/204/205, hybrid by default. Not yet externally audited. No NuGet dependencies.
// Every call first runs the library's power-on self-tests (once per process, SELF_TESTS.md).
// Same functions, suites, policies and error codes as the Python, Go, Swift, Dart and JVM bindings.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;

namespace UnitedValuta.Pq;

/// <summary>KEM suite ids (SPEC.md §3).</summary>
public static class KemSuite
{
    public const ushort XWing = 0x0001;
    public const ushort MlKem1024P384 = 0x0002;
    /// <summary>Pure ML-KEM-1024, opt-in (CNSA 2.0 end state).</summary>
    public const ushort MlKem1024 = 0x0003;
}

/// <summary>Signature suite ids (SPEC.md §3).</summary>
public static class SigSuite
{
    public const ushort MlDsa65Ed25519 = 0x0101;
    public const ushort MlDsa87Ed25519 = 0x0102;
    public const ushort SlhDsa128sEd25519 = 0x0103;
    public const ushort SlhDsa256sEd25519 = 0x0104;
    /// <summary>Pure ML-DSA-87, opt-in.</summary>
    public const ushort MlDsa87 = 0x0105;
}

/// <summary>A UV-PQ error; <see cref="Code"/> matches the TS / Rust / Python / Go / Dart / JVM codes.</summary>
public sealed class UvPqException : Exception
{
    static readonly Dictionary<int, string> Codes = new()
    {
        [-1] = "ENCODE", [-2] = "DECODE", [-3] = "VERSION", [-4] = "SUITE", [-5] = "POLICY", [-6] = "CONTEXT",
        [-7] = "NO_KEY", [-8] = "AUTH", [-9] = "TRUNCATED", [-10] = "UNSIGNED", [-11] = "SIGNER_UNKNOWN",
        [-12] = "BAD_SIGNATURE", [-13] = "KEY", [-14] = "KEM", [-15] = "BACKEND", [-20] = "NULL", [-99] = "PANIC",
    };

    public int Status { get; }
    public string Code { get; }

    public UvPqException(int status) : base($"UV-PQ error {CodeOf(status)} ({status})")
    {
        Status = status;
        Code = CodeOf(status);
    }

    public static string CodeOf(int status) => Codes.TryGetValue(status, out var c) ? c : "UNKNOWN";
}

/// <summary>A key pair. <see cref="Dispose"/> overwrites the managed copy of the secret key with zeros.</summary>
public sealed class KeyPair : IDisposable
{
    public byte[] Secret { get; }
    public byte[] Public { get; }

    public KeyPair(byte[] secret, byte[] publicKey)
    {
        Secret = secret;
        Public = publicKey;
    }

    public void Dispose() => UvPq.Wipe(Secret);
}

/// <summary>Result of <see cref="UvPq.Open"/>; <see cref="SignerKid"/> is null for an unsigned envelope.</summary>
public sealed class Opened
{
    public byte[] Plaintext { get; }
    public byte[]? SignerKid { get; }

    public Opened(byte[] plaintext, byte[]? signerKid)
    {
        Plaintext = plaintext;
        SignerKid = signerKid;
    }
}

/// <summary>
/// The UV-PQ library. The native library is found through the environment variable UVPQ_LIB (a full path), else by
/// the platform's normal search for uvpq_ffi.dll / libuvpq_ffi.so / libuvpq_ffi.dylib.
/// Secrets returned as byte[] are managed copies: the native buffer is wiped on release, the managed copy is the
/// caller's to clear (<see cref="Wipe"/>, or dispose the <see cref="KeyPair"/>). Store secret keys only protected
/// (<see cref="ProtectWithKek"/>, <see cref="ProtectWithPassphrase"/>).
/// </summary>
public static class UvPq
{
    static UvPq() => Native.EnsureResolver();

    /// <summary>Framed list as the C ABI expects: u32 big-endian length || bytes, per item.</summary>
    public static byte[] Frame(IEnumerable<byte[]> items)
    {
        var list = new List<byte>();
        foreach (var i in items)
        {
            uint n = checked((uint)i.Length);
            list.Add((byte)(n >> 24)); list.Add((byte)(n >> 16)); list.Add((byte)(n >> 8)); list.Add((byte)n);
            list.AddRange(i);
        }
        return list.ToArray();
    }

    public static string Version
    {
        get
        {
            // Marshal.PtrToStringUTF8 is not in netstandard2.0: read up to the NUL by hand.
            IntPtr p = Native.uvpq_version();
            if (p == IntPtr.Zero) return "";
            int n = 0;
            while (Marshal.ReadByte(p, n) != 0) n++;
            var a = new byte[n];
            Marshal.Copy(p, a, 0, n);
            return Encoding.UTF8.GetString(a);
        }
    }

    /// <summary>Overwrite a managed buffer that held secret material with zeros.</summary>
    public static void Wipe(byte[]? secret)
    {
        if (secret == null) return;
#if NET5_0_OR_GREATER
        CryptographicOperations.ZeroMemory(secret);
#else
        Array.Clear(secret, 0, secret.Length);
#endif
    }

    /// <summary>Run the power-on known-answer tests again; throws BACKEND if one fails.</summary>
    public static void SelfTest() => Ok(Native.uvpq_selftest());

    public static KeyPair GenerateKemKey(ushort suite = KemSuite.XWing) => Pair((ref Native.Buf s, ref Native.Buf p) => Native.uvpq_kem_generate_suite(suite, ref s, ref p));

    public static KeyPair GenerateSigKey(ushort suite = SigSuite.MlDsa65Ed25519) => Pair((ref Native.Buf s, ref Native.Buf p) => Native.uvpq_sig_generate(suite, ref s, ref p));

    public static byte[] PublicKey(byte[] secret) => Out((ref Native.Buf b) => Native.uvpq_public_key(secret, Len(secret), ref b));

    public static byte[] KeyId(byte[] publicKey)
    {
        var kid = new byte[16];
        Ok(Native.uvpq_key_id(publicKey, Len(publicKey), kid));
        return kid;
    }

    public static byte[] Seal(byte[] plaintext, string context, IEnumerable<byte[]> recipients, byte[]? signer = null)
    {
        byte[] ctx = Utf8(context), rec = Frame(recipients), s = signer ?? Array.Empty<byte>();
        return Out((ref Native.Buf b) => Native.uvpq_seal(plaintext, Len(plaintext), ctx, Len(ctx), rec, Len(rec), s, Len(s), ref b));
    }

    /// <summary>
    /// requireSignature: null = default (signers given => signature required), true = always, false = allow unsigned.
    /// allowV1: accept legacy v1 envelopes, which are not key-committing (refused otherwise).
    /// euStrict: open under the opt-in EU strict policy (refuses 0x0103 and other suites it does not list).
    /// </summary>
    public static Opened Open(byte[] envelope, string context, IEnumerable<byte[]> keys, IEnumerable<byte[]>? signers = null,
                              bool? requireSignature = null, bool allowV1 = false, bool euStrict = false)
    {
        byte[] ctx = Utf8(context), ks = Frame(keys), ss = Frame(signers ?? Array.Empty<byte[]>());
        int req = requireSignature is null ? 0 : (requireSignature.Value ? 1 : 2);
        if (allowV1) req |= 4;
        if (euStrict) req |= 8;
        var kid = new byte[16];
        var b = new Native.Buf();
        int r = Native.uvpq_open(envelope, Len(envelope), ctx, Len(ctx), ks, Len(ks), ss, Len(ss), req, ref b, kid);
        byte[] pt = Take(ref b);
        Ok(r);
        bool unsigned = true;
        foreach (var x in kid) if (x != 0) unsigned = false;
        return new Opened(pt, unsigned ? null : kid);
    }

    public static byte[] Rewrap(byte[] envelope, IEnumerable<byte[]> keys, IEnumerable<byte[]>? add = null, IEnumerable<byte[]>? removeKids = null)
    {
        byte[] ks = Frame(keys), ad = Frame(add ?? Array.Empty<byte[]>());
        var rmList = new List<byte>();
        foreach (var k in removeKids ?? Array.Empty<byte[]>()) rmList.AddRange(k);
        byte[] rm = rmList.ToArray();
        return Out((ref Native.Buf b) => Native.uvpq_rewrap(envelope, Len(envelope), ks, Len(ks), ad, Len(ad), rm, Len(rm), ref b));
    }

    public static byte[] Sign(byte[] secret, string context, byte[] message)
    {
        byte[] ctx = Utf8(context);
        return Out((ref Native.Buf b) => Native.uvpq_sign(secret, Len(secret), ctx, Len(ctx), message, Len(message), ref b));
    }

    /// <summary>Default policy (hybrid suites). true / false; errors (bad context, policy) throw.</summary>
    public static bool Verify(byte[] publicKey, string context, byte[] message, byte[] signature)
        => VerifyWith(Native.uvpq_verify, publicKey, context, message, signature);

    /// <summary>CNSA 2.0 policy: accepts only the pure ML-DSA-87 suite (0x0105).</summary>
    public static bool VerifyCnsa2(byte[] publicKey, string context, byte[] message, byte[] signature)
        => VerifyWith(Native.uvpq_verify_cnsa2, publicKey, context, message, signature);

    /// <summary>EU strict policy (opt-in, docs/EU_PROFILE.md): only 0x0101, 0x0102, 0x0104; 0x0103 and 0x0105 are refused with POLICY.</summary>
    public static bool VerifyEuStrict(byte[] publicKey, string context, byte[] message, byte[] signature)
        => VerifyWith(Native.uvpq_verify_eu_strict, publicKey, context, message, signature);

    public static bool[] VerifyMany(string context, byte[] message, IEnumerable<byte[]> publics, IEnumerable<byte[]> signatures)
    {
        byte[] ctx = Utf8(context), fp = Frame(publics), fs = Frame(signatures);
        byte[] o = Out((ref Native.Buf b) => Native.uvpq_verify_many(ctx, Len(ctx), message, Len(message), fp, Len(fp), fs, Len(fs), ref b));
        var res = new bool[o.Length];
        for (int i = 0; i < o.Length; i++) res[i] = o[i] == 1;
        return res;
    }

    /// <summary>Raw KEM (suites 0x0001 / 0x0002): secret = 32-byte seed, public = raw encapsulation key.</summary>
    public static KeyPair KemGenerateRaw(ushort suite) => Pair((ref Native.Buf s, ref Native.Buf p) => Native.uvpq_kem_generate_raw(suite, ref s, ref p));

    public static byte[] KemPublicFromSeed(ushort suite, byte[] seed) => Out((ref Native.Buf b) => Native.uvpq_kem_generate_derand(suite, seed, Len(seed), ref b));

    public static (byte[] Ciphertext, byte[] SharedSecret) KemEncapsulate(ushort suite, byte[] publicKey)
    {
        var ss = new byte[32];
        var b = new Native.Buf();
        int r = Native.uvpq_kem_encapsulate(suite, publicKey, Len(publicKey), ref b, ss);
        byte[] ct = Take(ref b);
        Ok(r);
        return (ct, ss);
    }

    /// <summary>Implicit rejection: a wrong ciphertext of the right length gives a pseudorandom secret, not an error.</summary>
    public static byte[] KemDecapsulate(ushort suite, byte[] seed, byte[] ciphertext)
    {
        var ss = new byte[32];
        Ok(Native.uvpq_kem_decapsulate(suite, seed, Len(seed), ciphertext, Len(ciphertext), ss));
        return ss;
    }

    public static byte[] ProtectWithKek(byte[] secret, byte[] kek, string label = "")
    {
        if (kek.Length != 32) throw new UvPqException(-13);
        byte[] lb = Utf8(label);
        return Out((ref Native.Buf b) => Native.uvpq_protect_kek(secret, Len(secret), kek, lb, Len(lb), ref b));
    }

    public static byte[] UnprotectWithKek(byte[] blob, byte[] kek)
    {
        if (kek.Length != 32) throw new UvPqException(-13);
        return Out((ref Native.Buf b) => Native.uvpq_unprotect_kek(blob, Len(blob), kek, ref b));
    }

    /// <summary>Argon2id; memoryKib / passes / parallelism all 0 = library defaults. Below the floor is refused.</summary>
    public static byte[] ProtectWithPassphrase(byte[] secret, byte[] passphrase, string label = "", uint memoryKib = 0, uint passes = 0, uint parallelism = 0)
    {
        byte[] lb = Utf8(label);
        return Out((ref Native.Buf b) => Native.uvpq_protect_passphrase(secret, Len(secret), passphrase, Len(passphrase), memoryKib, passes, parallelism, lb, Len(lb), ref b));
    }

    public static byte[] UnprotectWithPassphrase(byte[] blob, byte[] passphrase)
        => Out((ref Native.Buf b) => Native.uvpq_unprotect_passphrase(blob, Len(blob), passphrase, Len(passphrase), ref b));

    // ---- internals ----
    delegate int OutCall(ref Native.Buf b);
    delegate int PairCall(ref Native.Buf s, ref Native.Buf p);
    delegate int VerifyCall(byte[] pub, nuint pubLen, byte[] ctx, nuint ctxLen, byte[] msg, nuint msgLen, byte[] sig, nuint sigLen);

    static nuint Len(byte[]? a) => (nuint)(a?.Length ?? 0);
    static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    static void Ok(int r)
    {
        if (r != 0) throw new UvPqException(r);
    }

    static byte[] Take(ref Native.Buf b)
    {
        try
        {
            if (b.ptr == IntPtr.Zero || b.len == 0) return Array.Empty<byte>();
            var a = new byte[checked((int)b.len)];
            Marshal.Copy(b.ptr, a, 0, a.Length);
            return a;
        }
        finally
        {
            Native.uvpq_buf_free(ref b);
        }
    }

    static byte[] Out(OutCall f)
    {
        var b = new Native.Buf();
        int r = f(ref b);
        byte[] o = Take(ref b);
        Ok(r);
        return o;
    }

    static KeyPair Pair(PairCall f)
    {
        Native.Buf s = new(), p = new();
        int r = f(ref s, ref p);
        byte[] sec = Take(ref s), pub = Take(ref p);
        Ok(r);
        return new KeyPair(sec, pub);
    }

    static bool VerifyWith(VerifyCall f, byte[] pub, string context, byte[] message, byte[] signature)
    {
        byte[] ctx = Utf8(context);
        int r = f(pub, Len(pub), ctx, Len(ctx), message, Len(message), signature, Len(signature));
        if (r < 0) throw new UvPqException(r);
        return r == 1;
    }
}

/// <summary>Raw P/Invoke declarations, one per C ABI function used. byte[] arguments are pinned, not copied.</summary>
internal static class Native
{
    const string Lib = "uvpq_ffi";
    static int resolverSet;

    internal static void EnsureResolver()
    {
        if (System.Threading.Interlocked.Exchange(ref resolverSet, 1) != 0) return;
        string? env = Environment.GetEnvironmentVariable("UVPQ_LIB");
        // LoadLibrary wants backslashes; CI and shells often pass forward slashes.
        if (env != null && Environment.OSVersion.Platform == PlatformID.Win32NT) env = env.Replace('/', '\\');
#if NET5_0_OR_GREATER
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, asm, path) =>
            name != Lib || string.IsNullOrEmpty(env) ? IntPtr.Zero : NativeLibrary.Load(env!));
#else
        // netstandard2.0 has no NativeLibrary. On Windows (.NET Framework 4.8) load the library by full path first:
        // DllImport("uvpq_ffi") then binds to the module already loaded under that name. Elsewhere the normal search
        // applies (put the library next to the application or on the loader path).
        if (!string.IsNullOrEmpty(env) && Environment.OSVersion.Platform == PlatformID.Win32NT && LoadLibraryW(env!) == IntPtr.Zero)
            throw new DllNotFoundException("UVPQ_LIB could not be loaded: " + env + " (Win32 error " + Marshal.GetLastWin32Error() + ")");
#endif
    }

#if !NET5_0_OR_GREATER
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr LoadLibraryW(string path);
#endif

    [StructLayout(LayoutKind.Sequential)]
    internal struct Buf
    {
        public IntPtr ptr;
        public nuint len;
    }

    [DllImport(Lib)] internal static extern IntPtr uvpq_version();
    [DllImport(Lib)] internal static extern int uvpq_selftest();
    [DllImport(Lib)] internal static extern void uvpq_buf_free(ref Buf buf);
    [DllImport(Lib)] internal static extern int uvpq_kem_generate_suite(ushort suite, ref Buf sec, ref Buf pub);
    [DllImport(Lib)] internal static extern int uvpq_sig_generate(ushort suite, ref Buf sec, ref Buf pub);
    [DllImport(Lib)] internal static extern int uvpq_kem_generate_raw(ushort suite, ref Buf seed, ref Buf pub);
    [DllImport(Lib)] internal static extern int uvpq_kem_generate_derand(ushort suite, byte[] seed, nuint seedLen, ref Buf pub);
    [DllImport(Lib)] internal static extern int uvpq_kem_encapsulate(ushort suite, byte[] pk, nuint pkLen, ref Buf ct, [Out] byte[] ss32);
    [DllImport(Lib)] internal static extern int uvpq_kem_decapsulate(ushort suite, byte[] seed, nuint seedLen, byte[] ct, nuint ctLen, [Out] byte[] ss32);
    [DllImport(Lib)] internal static extern int uvpq_public_key(byte[] secret, nuint secretLen, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_key_id(byte[] pub, nuint pubLen, [Out] byte[] out16);
    [DllImport(Lib)] internal static extern int uvpq_seal(byte[] pt, nuint ptLen, byte[] ctx, nuint ctxLen, byte[] rec, nuint recLen, byte[] signer, nuint signerLen, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_open(byte[] env, nuint envLen, byte[] ctx, nuint ctxLen, byte[] keys, nuint keysLen, byte[] signers, nuint signersLen, int requireSignature, ref Buf o, [Out] byte[] signerKid16);
    [DllImport(Lib)] internal static extern int uvpq_rewrap(byte[] env, nuint envLen, byte[] keys, nuint keysLen, byte[] add, nuint addLen, byte[] rm, nuint rmLen, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_sign(byte[] secret, nuint secretLen, byte[] ctx, nuint ctxLen, byte[] msg, nuint msgLen, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_verify(byte[] pub, nuint pubLen, byte[] ctx, nuint ctxLen, byte[] msg, nuint msgLen, byte[] sig, nuint sigLen);
    [DllImport(Lib)] internal static extern int uvpq_verify_cnsa2(byte[] pub, nuint pubLen, byte[] ctx, nuint ctxLen, byte[] msg, nuint msgLen, byte[] sig, nuint sigLen);
    [DllImport(Lib)] internal static extern int uvpq_verify_eu_strict(byte[] pub, nuint pubLen, byte[] ctx, nuint ctxLen, byte[] msg, nuint msgLen, byte[] sig, nuint sigLen);
    [DllImport(Lib)] internal static extern int uvpq_verify_many(byte[] ctx, nuint ctxLen, byte[] msg, nuint msgLen, byte[] publics, nuint publicsLen, byte[] sigs, nuint sigsLen, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_protect_kek(byte[] secret, nuint secretLen, byte[] kek32, byte[] label, nuint labelLen, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_unprotect_kek(byte[] blob, nuint blobLen, byte[] kek32, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_protect_passphrase(byte[] secret, nuint secretLen, byte[] pass, nuint passLen, uint memoryKib, uint passes, uint parallelism, byte[] label, nuint labelLen, ref Buf o);
    [DllImport(Lib)] internal static extern int uvpq_unprotect_passphrase(byte[] blob, nuint blobLen, byte[] pass, nuint passLen, ref Buf o);
}
