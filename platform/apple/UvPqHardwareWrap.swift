// UV-PQ SPEC §8 method 3, Apple side: a Secure Enclave P-256 key wraps the 32-byte DEK with
// ECIES (cofactor, variable IV, X9.63-SHA256, AES-GCM); the UV-PQ hybrid secret key never enters the enclave.
// Secure Enclave ECIES takes no AAD, so the core's aad is bound by encrypting SHA-256(aad) || DEK and checking
// the prefix on unwrap (the AES-GCM tag of the ECIES output authenticates both).
// Status: SOURCE_READY, DEVICE_VERIFY_REQUIRED (not compiled in CI). Research round 2026-12-09. Apache-2.0.
import CryptoKit
import Foundation
import Security

public enum HardwareRefused: Error { case unavailable(String), refused(String) }

public final class UvPqHardwareWrap {
    public static let platformSecureEnclave: UInt8 = 3 // == uvpq::keys::hw_platform::APPLE_SECURE_ENCLAVE
    public let alias: String
    public let platform = platformSecureEnclave
    private let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    public init(alias: String, requireUserPresence: Bool = false) throws {
        guard SecureEnclave.isAvailable else { throw HardwareRefused.unavailable("no Secure Enclave") }
        self.alias = alias
        if try loadKey() == nil { try createKey(requireUserPresence) }
    }

    private var tag: Data { Data("com.unitedvaluta.pq.hw.\(alias)".utf8) }

    private func loadKey() throws -> SecKey? {
        let q: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: tag,
                                kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave, kSecReturnRef as String: true]
        var item: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &item)
        if st == errSecItemNotFound { return nil }
        guard st == errSecSuccess else { throw HardwareRefused.refused("keychain \(st)") }
        return (item as! SecKey)
    }

    private func createKey(_ userPresence: Bool) throws {
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if userPresence { flags.insert(.userPresence) }
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &err) else {
            throw HardwareRefused.refused("access control")
        }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256,
                                    kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
                                    kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true, kSecAttrApplicationTag as String: tag,
                                                                    kSecAttrAccessControl as String: ac]]
        guard SecKeyCreateRandomKey(attrs as CFDictionary, &err) != nil else { throw HardwareRefused.refused("create key") }
    }

    private func key() throws -> SecKey {
        guard let k = try loadKey() else { throw HardwareRefused.refused("wrapping key missing (device reset or key invalidated)") }
        return k
    }

    public func wrap(dek: Data, aad: Data) throws -> Data {
        precondition(dek.count == 32)
        guard let pub = SecKeyCopyPublicKey(try key()) else { throw HardwareRefused.refused("public key") }
        var err: Unmanaged<CFError>?
        let pt = Data(SHA256.hash(data: aad)) + dek
        guard let ct = SecKeyCreateEncryptedData(pub, algorithm, pt as CFData, &err) else { throw HardwareRefused.refused("wrap") }
        return ct as Data
    }

    public func unwrap(wrapped: Data, aad: Data) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let pt = SecKeyCreateDecryptedData(try key(), algorithm, wrapped as CFData, &err) as Data?, pt.count == 64 else {
            throw HardwareRefused.refused("unwrap")
        }
        let want = Data(SHA256.hash(data: aad))
        var diff: UInt8 = 0
        for i in 0..<32 { diff |= pt[pt.startIndex + i] ^ want[want.startIndex + i] }
        guard diff == 0 else { throw HardwareRefused.refused("aad mismatch") }
        return pt.suffix(32)
    }
}
