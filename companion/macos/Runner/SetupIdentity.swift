import Foundation
import Security

enum SetupIdentityError: Error { case keychain, certificate, mismatch }

/// The companion's own client identity for the guided setup (§7.2, §3.10 D9): a
/// P-256 key generated in this user's login Keychain, permanent and not
/// extractable, so the private key never exists outside the Keychain. The Rust
/// core builds the request that this key signs; the certificate the helper
/// returns is added beside it and resolved as a `SecIdentity`, the same kind of
/// reference `KeychainIdentity.importPKCS12` saves, so `PinnedTransport` uses it
/// unchanged.
enum SetupIdentity {
    static let tagPrefix = "dev.vaultwarden.companionSlice.setup-identity."

    static func newTag() -> String { tagPrefix + UUID().uuidString.lowercased() }

    /// Only tags this bridge makes: the prefix and a lowercase UUID.
    static func validTag(_ tag: String) -> Bool {
        guard tag.hasPrefix(tagPrefix) else { return false }
        let rest = tag.dropFirst(tagPrefix.count)
        return rest.count == 36 && UUID(uuidString: String(rest)) != nil && rest == rest.lowercased()
    }

    /// Creates the key; returns its public point (SEC1 uncompressed, 65 bytes).
    static func createKey(tag: String) throws -> Data {
        guard validTag(tag) else { throw SetupIdentityError.keychain }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrIsExtractable as String: false,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrLabel as String: "Vaultwarden Access companion",
            ] as [String: Any],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let point = publicPoint(key) else {
            error?.release()
            throw SetupIdentityError.keychain
        }
        return point
    }

    static func publicPoint(_ key: SecKey) -> Data? {
        guard let publicKey = SecKeyCopyPublicKey(key),
              let data = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
              data.count == 65, data.first == 0x04 else { return nil }
        return data
    }

    static func key(tag: String) throws -> SecKey {
        guard validTag(tag) else { throw SetupIdentityError.keychain }
        var result: CFTypeRef?
        let query: [String: Any] = [kSecClass as String: kSecClassKey,
                                    kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                                    kSecAttrApplicationTag as String: Data(tag.utf8),
                                    kSecReturnRef as String: true]
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let result,
              CFGetTypeID(result) == SecKeyGetTypeID() else { throw SetupIdentityError.keychain }
        return (result as! SecKey)
    }

    /// ECDSA with SHA-256 over `message` (the request info); a DER signature.
    static func sign(tag: String, message: Data) throws -> Data {
        guard message.count <= 4096 else { throw SetupIdentityError.keychain }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(try key(tag: tag), .ecdsaSignatureMessageX962SHA256,
                                                    message as CFData, &error) as Data? else {
            error?.release()
            throw SetupIdentityError.keychain
        }
        return signature
    }

    /// Adds the issued certificate and returns the identity's persistent
    /// reference. The certificate must carry exactly this key.
    static func install(tag: String, certificate der: Data) throws -> Data {
        let key = try key(tag: tag)
        guard der.count <= 16_384, let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let certified = SecCertificateCopyKey(certificate),
              let certifiedPoint = SecKeyCopyExternalRepresentation(certified, nil) as Data?,
              let point = publicPoint(key) else { throw SetupIdentityError.certificate }
        guard certifiedPoint == point else { throw SetupIdentityError.mismatch }
        let add: [String: Any] = [kSecClass as String: kSecClassCertificate,
                                  kSecValueRef as String: certificate,
                                  kSecAttrLabel as String: "Vaultwarden Access companion"]
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw SetupIdentityError.keychain }
        var identity: SecIdentity?
        guard SecIdentityCreateWithCertificate(nil, certificate, &identity) == errSecSuccess, let identity else {
            throw SetupIdentityError.keychain
        }
        var reference: CFTypeRef?
        let query: [String: Any] = [kSecClass as String: kSecClassIdentity,
                                    kSecMatchItemList as String: [identity],
                                    kSecReturnPersistentRef as String: true]
        guard SecItemCopyMatching(query as CFDictionary, &reference) == errSecSuccess,
              let reference = reference as? Data else { throw SetupIdentityError.keychain }
        // The saved reference must resolve to this certificate (as the PKCS#12 import checks).
        let resolved = try KeychainIdentity.resolve(reference)
        var resolvedCertificate: SecCertificate?
        guard SecIdentityCopyCertificate(resolved, &resolvedCertificate) == errSecSuccess, let resolvedCertificate,
              SecCertificateCopyData(resolvedCertificate) as Data == der else { throw SetupIdentityError.mismatch }
        return reference
    }

    /// Removes an abandoned key (an enrollment that never completed).
    static func delete(tag: String) {
        guard validTag(tag) else { return }
        SecItemDelete([kSecClass as String: kSecClassKey,
                       kSecAttrApplicationTag as String: Data(tag.utf8)] as CFDictionary)
    }
}
