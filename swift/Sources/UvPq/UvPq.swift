// UV-PQ for Swift over the Rust core's C ABI (rust/uvpq-ffi/include/uvpq.h).
// Built on NIST FIPS 203/204/205, hybrid by default. Not yet externally audited.
// Every call first runs the module's power-on self-tests (once per process, SELF_TESTS.md).
import CUvPq
import Foundation

public enum KemSuite {
    public static let xWing: UInt16 = 0x0001
    public static let mlKem1024P384: UInt16 = 0x0002
    public static let mlKem1024: UInt16 = 0x0003 // pure, opt-in
}

public enum SigSuite {
    public static let mlDsa65Ed25519: UInt16 = 0x0101
    public static let mlDsa87Ed25519: UInt16 = 0x0102
    public static let slhDsa128sEd25519: UInt16 = 0x0103
    public static let slhDsa256sEd25519: UInt16 = 0x0104
    public static let mlDsa87: UInt16 = 0x0105 // pure, opt-in
}

/// A UV-PQ error; `code` matches the TS / Rust / Dart / JVM / Python / Go codes.
public struct UvPqError: Error, Equatable {
    public let status: Int32
    public var code: String {
        [-1: "ENCODE", -2: "DECODE", -3: "VERSION", -4: "SUITE", -5: "POLICY", -6: "CONTEXT", -7: "NO_KEY", -8: "AUTH",
         -9: "TRUNCATED", -10: "UNSIGNED", -11: "SIGNER_UNKNOWN", -12: "BAD_SIGNATURE", -13: "KEY", -14: "KEM",
         -15: "BACKEND", -20: "NULL", -99: "PANIC"][Int(status)] ?? "UNKNOWN"
    }
}

public struct KeyPair { public let secret: Data; public let public_: Data }
public struct Opened { public let plaintext: Data; public let signerKid: Data? }

/// Framed list as the C ABI expects: u32 big-endian length || bytes, per item.
public func frame(_ items: [Data]) -> Data {
    var out = Data()
    for i in items {
        var l = UInt32(i.count).bigEndian
        out.append(Data(bytes: &l, count: 4))
        out.append(i)
    }
    return out
}

@inline(__always) private func ok(_ r: Int32) throws { if r != 0 { throw UvPqError(status: r) } }

private func take(_ b: inout uvpq_buf) -> Data {
    defer { uvpq_buf_free(&b) }
    guard let p = b.ptr, b.len > 0 else { return Data() }
    return Data(bytes: p, count: b.len)
}

/// Calls `f` with stable pointers to each `Data` (nil for empty).
private func with<R>(_ ds: [Data], _ f: ([UnsafePointer<UInt8>?]) throws -> R) throws -> R {
    func go(_ i: Int, _ acc: [UnsafePointer<UInt8>?]) throws -> R {
        if i == ds.count { return try f(acc) }
        return try ds[i].withUnsafeBytes { raw in
            try go(i + 1, acc + [raw.count == 0 ? nil : raw.bindMemory(to: UInt8.self).baseAddress])
        }
    }
    return try go(0, [])
}

public enum UvPq {
    public static var version: String { String(cString: uvpq_version()) }

    public static func selfTest() throws { try ok(uvpq_selftest()) }

    private static func pair(_ f: (UnsafeMutablePointer<uvpq_buf>, UnsafeMutablePointer<uvpq_buf>) -> Int32) throws -> KeyPair {
        var s = uvpq_buf(), p = uvpq_buf()
        let r = f(&s, &p)
        let kp = KeyPair(secret: take(&s), public_: take(&p))
        try ok(r)
        return kp
    }

    private static func out(_ f: (UnsafeMutablePointer<uvpq_buf>) -> Int32) throws -> Data {
        var o = uvpq_buf()
        let r = f(&o)
        let d = take(&o)
        try ok(r)
        return d
    }

    public static func generateKemKey(_ suite: UInt16 = KemSuite.xWing) throws -> KeyPair {
        try pair { uvpq_kem_generate_suite(suite, $0, $1) }
    }

    public static func generateSigKey(_ suite: UInt16 = SigSuite.mlDsa65Ed25519) throws -> KeyPair {
        try pair { uvpq_sig_generate(suite, $0, $1) }
    }

    public static func publicKey(_ secret: Data) throws -> Data {
        try with([secret]) { p in try out { uvpq_public_key(p[0], secret.count, $0) } }
    }

    public static func keyId(_ pub: Data) throws -> Data {
        var kid = [UInt8](repeating: 0, count: 16)
        try with([pub]) { p in try ok(uvpq_key_id(p[0], pub.count, &kid)) }
        return Data(kid)
    }

    public static func seal(_ plaintext: Data, context: String, recipients: [Data], signer: Data? = nil) throws -> Data {
        let ctx = Data(context.utf8), rec = frame(recipients), s = signer ?? Data()
        return try with([plaintext, ctx, rec, s]) { p in
            try out { uvpq_seal(p[0], plaintext.count, p[1], ctx.count, p[2], rec.count, p[3], s.count, $0) }
        }
    }

    /// requireSignature: nil = default (signers given => required), true = always, false = allow unsigned.
    public static func open(_ envelope: Data, context: String, keys: [Data], signers: [Data] = [], requireSignature: Bool? = nil, allowV1: Bool = false, euStrict: Bool = false) throws -> Opened {
        let ctx = Data(context.utf8), ks = frame(keys), ss = frame(signers)
        let req: Int32 = (requireSignature == nil ? 0 : (requireSignature! ? 1 : 2)) | (allowV1 ? 4 : 0) | (euStrict ? 8 : 0)  // v1 refused unless asked; 8 = opt-in EU strict policy
        var kid = [UInt8](repeating: 0, count: 16)
        let pt = try with([envelope, ctx, ks, ss]) { p in
            try out { uvpq_open(p[0], envelope.count, p[1], ctx.count, p[2], ks.count, p[3], ss.count, req, $0, &kid) }
        }
        return Opened(plaintext: pt, signerKid: kid.allSatisfy { $0 == 0 } ? nil : Data(kid))
    }

    public static func rewrap(_ envelope: Data, keys: [Data], add: [Data] = [], removeKids: [Data] = []) throws -> Data {
        let ks = frame(keys), ad = frame(add), rm = removeKids.reduce(Data(), +)
        return try with([envelope, ks, ad, rm]) { p in
            try out { uvpq_rewrap(p[0], envelope.count, p[1], ks.count, p[2], ad.count, p[3], rm.count, $0) }
        }
    }

    public static func sign(_ secret: Data, context: String, message: Data) throws -> Data {
        let ctx = Data(context.utf8)
        return try with([secret, ctx, message]) { p in
            try out { uvpq_sign(p[0], secret.count, p[1], ctx.count, p[2], message.count, $0) }
        }
    }

    private static func verifyWith(_ f: (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> Int32,
                                   _ pub: Data, _ context: String, _ message: Data, _ signature: Data) throws -> Bool {
        let ctx = Data(context.utf8)
        let r = try with([pub, ctx, message, signature]) { p in f(p[0], pub.count, p[1], ctx.count, p[2], message.count, p[3], signature.count) }
        if r < 0 { throw UvPqError(status: r) }
        return r == 1
    }

    /// Default (hybrid) policy.
    public static func verify(_ pub: Data, context: String, message: Data, signature: Data) throws -> Bool {
        try verifyWith({ uvpq_verify($0, $1, $2, $3, $4, $5, $6, $7) }, pub, context, message, signature)
    }

    /// CNSA 2.0 policy: only the pure ML-DSA-87 suite (0x0105).
    public static func verifyCnsa2(_ pub: Data, context: String, message: Data, signature: Data) throws -> Bool {
        try verifyWith({ uvpq_verify_cnsa2($0, $1, $2, $3, $4, $5, $6, $7) }, pub, context, message, signature)
    }

    /// EU strict policy (opt-in, docs/EU_PROFILE.md): only 0x0101, 0x0102, 0x0104; 0x0103 and 0x0105 are refused with POLICY.
    public static func verifyEuStrict(_ pub: Data, context: String, message: Data, signature: Data) throws -> Bool {
        try verifyWith({ uvpq_verify_eu_strict($0, $1, $2, $3, $4, $5, $6, $7) }, pub, context, message, signature)
    }

    public static func verifyMany(context: String, message: Data, publics: [Data], signatures: [Data]) throws -> [Bool] {
        let ctx = Data(context.utf8), fp = frame(publics), fs = frame(signatures)
        let d = try with([ctx, message, fp, fs]) { p in
            try out { uvpq_verify_many(p[0], ctx.count, p[1], message.count, p[2], fp.count, p[3], fs.count, $0) }
        }
        return d.map { $0 == 1 }
    }

    public static func kemPublicFromSeed(_ suite: UInt16, seed: Data) throws -> Data {
        try with([seed]) { p in try out { uvpq_kem_generate_derand(suite, p[0], seed.count, $0) } }
    }

    public static func kemDecapsulate(_ suite: UInt16, seed: Data, ciphertext: Data) throws -> Data {
        var ss = [UInt8](repeating: 0, count: 32)
        try with([seed, ciphertext]) { p in try ok(uvpq_kem_decapsulate(suite, p[0], seed.count, p[1], ciphertext.count, &ss)) }
        return Data(ss)
    }

    public static func kemEncapsulate(_ suite: UInt16, publicKey pub: Data) throws -> (ciphertext: Data, sharedSecret: Data) {
        var ss = [UInt8](repeating: 0, count: 32)
        let ct = try with([pub]) { p in try out { uvpq_kem_encapsulate(suite, p[0], pub.count, $0, &ss) } }
        return (ct, Data(ss))
    }

    public static func protectWithKek(_ secret: Data, kek: Data, label: String = "") throws -> Data {
        guard kek.count == 32 else { throw UvPqError(status: -13) }
        let lb = Data(label.utf8)
        return try with([secret, kek, lb]) { p in try out { uvpq_protect_kek(p[0], secret.count, p[1], p[2], lb.count, $0) } }
    }

    public static func unprotectWithKek(_ blob: Data, kek: Data) throws -> Data {
        guard kek.count == 32 else { throw UvPqError(status: -13) }
        return try with([blob, kek]) { p in try out { uvpq_unprotect_kek(p[0], blob.count, p[1], $0) } }
    }
}

// MARK: - Hardware-wrapped secret keys (SPEC §8 method 3) over uvpq_hw_callbacks

/// A non-exportable hardware key that wraps a 32-byte DEK: on Apple, `UvPqHardwareWrap` in
/// platform/apple (Secure Enclave P-256, ECIES). `wrap` must authenticate `aad`; `unwrap` returns exactly
/// 32 bytes. Throwing fails closed (UvPqError KEY). The PQ secret itself never enters the hardware.
public protocol HardwareWrapper: AnyObject {
    var platform: UInt8 { get }
    var alias: String { get }
    func wrap(dek: Data, aad: Data) throws -> Data
    func unwrap(wrapped: Data, aad: Data) throws -> Data
}

private let hwWrapC: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, UnsafePointer<UInt8>?, Int,
                                     UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>?) -> Int32 = { ctx, dek, aad, aadLen, out, cap, outLen in
    guard let ctx, let dek, let out, let outLen else { return -1 }
    let w = Unmanaged<AnyObject>.fromOpaque(ctx).takeUnretainedValue() as! HardwareWrapper
    var d = Data(bytes: dek, count: 32)
    defer { d.resetBytes(in: 0..<d.count) }
    guard let r = try? w.wrap(dek: d, aad: aad.map { Data(bytes: $0, count: aadLen) } ?? Data()), r.count <= cap else { return -1 }
    r.copyBytes(to: out, count: r.count)
    outLen.pointee = r.count
    return 0
}

private let hwUnwrapC: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int,
                                       UnsafeMutablePointer<UInt8>?) -> Int32 = { ctx, wrapped, wLen, aad, aadLen, out in
    guard let ctx, let wrapped, let out else { return -1 }
    let w = Unmanaged<AnyObject>.fromOpaque(ctx).takeUnretainedValue() as! HardwareWrapper
    guard var dek = try? w.unwrap(wrapped: Data(bytes: wrapped, count: wLen), aad: aad.map { Data(bytes: $0, count: aadLen) } ?? Data()) else { return -1 }
    defer { dek.resetBytes(in: 0..<dek.count) }
    guard dek.count == 32 else { return -1 }
    dek.copyBytes(to: out, count: 32)
    return 0
}

extension UvPq {
    private static func withCallbacks<R>(_ hw: HardwareWrapper, _ f: (UnsafePointer<uvpq_hw_callbacks>) throws -> R) throws -> R {
        let alias = Data(hw.alias.utf8)
        let ctx = Unmanaged.passRetained(hw as AnyObject)
        defer { ctx.release() }
        return try alias.withUnsafeBytes { a in
            var cb = uvpq_hw_callbacks(ctx: ctx.toOpaque(), platform: hw.platform,
                                       alias: a.bindMemory(to: UInt8.self).baseAddress, alias_len: alias.count,
                                       wrap: hwWrapC, unwrap: hwUnwrapC)
            return try f(&cb)
        }
    }

    public static func protectWithHardware(_ secret: Data, hardware hw: HardwareWrapper, label: String = "") throws -> Data {
        let lb = Data(label.utf8)
        return try withCallbacks(hw) { cb in
            try with([secret, lb]) { p in try out { uvpq_protect_hw(p[0], secret.count, cb, p[1], lb.count, $0) } }
        }
    }

    public static func unprotectWithHardware(_ blob: Data, hardware hw: HardwareWrapper) throws -> Data {
        try withCallbacks(hw) { cb in
            try with([blob]) { p in try out { uvpq_unprotect_hw(p[0], blob.count, cb, $0) } }
        }
    }
}
