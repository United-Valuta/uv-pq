// The same vectors and checks as the Dart, JVM, Python and Go bindings.
import Foundation
import XCTest
@testable import UvPq

private let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

private func json(_ name: String) throws -> [String: Any] {
    let d = try Data(contentsOf: root.appendingPathComponent("vectors").appendingPathComponent(name))
    return try JSONSerialization.jsonObject(with: d) as! [String: Any]
}

private func hx(_ s: Any?) -> Data {
    let s = s as! String
    var d = Data(capacity: s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        d.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return d
}

private func code(_ f: () throws -> Any) -> String {
    do { _ = try f(); return "" } catch let e as UvPqError { return e.code } catch { return "OTHER" }
}

final class UvPqTests: XCTestCase {
    func testFrameVersionSelfTest() throws {
        XCTAssertEqual(frame([Data("ab".utf8), Data()]), Data([0, 0, 0, 2, 0x61, 0x62, 0, 0, 0, 0]))
        XCTAssertTrue(UvPq.version.contains("not yet externally audited"))
        try UvPq.selfTest()
    }

    func testTSVectors() throws {
        let v = try json("uvpq-v1-vectors.json")
        let keys = v["keys"] as! [String: [String: String]]
        for n in ["alice_kem", "bob_kem", "carol_kem", "signer_mldsa65_ed25519", "signer_mldsa87_ed25519"] {
            XCTAssertEqual(try UvPq.publicKey(hx(keys[n]!["secret_object"])), hx(keys[n]!["public_object"]), n)
            XCTAssertEqual(try UvPq.keyId(hx(keys[n]!["public_object"])), hx(keys[n]!["kid"]), n)
        }
        for s in v["signatures"] as! [[String: Any]] {
            let ctx = (s["verify_context"] ?? s["context"]) as! String
            let pub = hx(keys[s["signer"] as! String]!["public_object"])
            XCTAssertEqual(try UvPq.verify(pub, context: ctx, message: hx(s["message"]), signature: hx(s["object"])), s["expect"] as! Bool)
        }
        let signer = hx(keys["signer_mldsa65_ed25519"]!["public_object"])
        for e in v["envelopes"] as! [[String: Any]] {
            let sk = hx(keys[e["open_with"] as! String]!["secret_object"])
            let signed = e["signer"] != nil
            let r = try UvPq.open(hx(e["object"]), context: e["context"] as! String, keys: [sk], signers: [signer], requireSignature: signed, allowV1: true)
            XCTAssertEqual(r.plaintext, hx(e["plaintext"]))
            XCTAssertEqual(r.signerKid != nil, signed)
            XCTAssertEqual(code { try UvPq.open(hx(e["object"]), context: "uv-test/wrong", keys: [sk]) }, "CONTEXT")
        }
    }

    func testSealOpenRewrapAllSuites() throws {
        let alice = try UvPq.generateKemKey(), bob = try UvPq.generateKemKey(), carol = try UvPq.generateKemKey()
        let big = Data((0..<150_000).map { UInt8(truncatingIfNeeded: $0 * 7 + 3) })
        for suite in [SigSuite.mlDsa65Ed25519, SigSuite.mlDsa87Ed25519, SigSuite.slhDsa128sEd25519] {
            let s = try UvPq.generateSigKey(suite)
            let env = try UvPq.seal(big, context: "uv-swift/file", recipients: [alice.public_, bob.public_], signer: s.secret)
            let r = try UvPq.open(env, context: "uv-swift/file", keys: [bob.secret], signers: [s.public_], requireSignature: true)
            XCTAssertEqual(r.plaintext, big)
            XCTAssertEqual(r.signerKid, try UvPq.keyId(s.public_))
            XCTAssertEqual(code { try UvPq.open(env, context: "uv-swift/file", keys: [carol.secret], signers: [s.public_]) }, "NO_KEY")
            XCTAssertEqual(code { try UvPq.open(env, context: "uv-swift/file", keys: [bob.secret]) }, "SIGNER_UNKNOWN")
            var bad = env
            bad[bad.count - 1] ^= 1
            XCTAssertNotEqual(code { try UvPq.open(bad, context: "uv-swift/file", keys: [bob.secret], signers: [s.public_]) }, "")
            let moved = try UvPq.rewrap(env, keys: [alice.secret], add: [carol.public_],
                                        removeKids: [try UvPq.keyId(alice.public_), try UvPq.keyId(bob.public_)])
            XCTAssertEqual(try UvPq.open(moved, context: "uv-swift/file", keys: [carol.secret], signers: [s.public_]).plaintext, big)
        }
    }

    func testPurePQRawKEMVerifyManyKek() throws {
        let s = try UvPq.generateSigKey(SigSuite.mlDsa87)
        let sig = try UvPq.sign(s.secret, context: "uv-swift/cnsa2", message: Data("m".utf8))
        XCTAssertTrue(try UvPq.verifyCnsa2(s.public_, context: "uv-swift/cnsa2", message: Data("m".utf8), signature: sig))
        XCTAssertEqual(code { try UvPq.verify(s.public_, context: "uv-swift/cnsa2", message: Data("m".utf8), signature: sig) }, "POLICY")
        let xw = try json("xwing-draft11-vector1.json")
        XCTAssertEqual(try UvPq.kemPublicFromSeed(KemSuite.xWing, seed: hx(xw["sk"])), hx(xw["pk"]))
        XCTAssertEqual(try UvPq.kemDecapsulate(KemSuite.xWing, seed: hx(xw["sk"]), ciphertext: hx(xw["ct"])), hx(xw["ss"]))
        let a = try UvPq.generateSigKey()
        let sa = try UvPq.sign(a.secret, context: "uv-swift/vote", message: Data("block".utf8))
        XCTAssertEqual(try UvPq.verifyMany(context: "uv-swift/vote", message: Data("block".utf8), publics: [a.public_, a.public_], signatures: [sa, sig]), [true, false])
        let kek = Data(repeating: 7, count: 32)
        let blob = try UvPq.protectWithKek(a.secret, kek: kek, label: "device")
        XCTAssertEqual(try UvPq.unprotectWithKek(blob, kek: kek), a.secret)
        XCTAssertNotEqual(code { try UvPq.unprotectWithKek(blob, kek: Data(count: 32)) }, "")
    }

    func testHardwareWrapBridgeFailsClosed() throws {
        let k = try UvPq.generateSigKey()
        let hw = SoftHw(alias: "uvpq.wallet.v1")
        let blob = try UvPq.protectWithHardware(k.secret, hardware: hw, label: "device")
        XCTAssertEqual(try UvPq.unprotectWithHardware(blob, hardware: hw), k.secret)
        XCTAssertEqual(code { try UvPq.unprotectWithHardware(blob, hardware: SoftHw(alias: "uvpq.wallet.v2")) }, "KEY")
        XCTAssertEqual(code { try UvPq.unprotectWithHardware(blob, hardware: SoftHw(alias: "uvpq.wallet.v1")) }, "KEY") // other hardware key
        hw.refuse = true
        XCTAssertEqual(code { try UvPq.unprotectWithHardware(blob, hardware: hw) }, "KEY")
        XCTAssertEqual(code { try UvPq.protectWithHardware(k.secret, hardware: hw) }, "KEY")
    }
}

/// Software test double (platform 0xF0): wrapped = 16-byte random handle; the DEK and aad stay in memory.
private final class SoftHw: HardwareWrapper {
    let platform: UInt8 = 0xF0
    let alias: String
    var refuse = false
    private var store: [Data: (Data, Data)] = [:]
    init(alias: String) { self.alias = alias }
    struct Refused: Error {}
    func wrap(dek: Data, aad: Data) throws -> Data {
        if refuse { throw Refused() }
        let h = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        store[h] = (dek, aad)
        return h
    }
    func unwrap(wrapped: Data, aad: Data) throws -> Data {
        guard !refuse, let (dek, a) = store[wrapped], a == aad else { throw Refused() }
        return dek
    }
}
