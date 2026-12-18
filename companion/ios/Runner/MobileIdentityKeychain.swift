import Foundation
import Security

/// The phone's mTLS key for a pairing (design §4.3, MQ4): generated in the
/// Secure Enclave (or, in a `COMPANION_IDENTITY_KEYCHAIN_KEY` build, as a
/// non-extractable Keychain key), `WhenUnlockedThisDeviceOnly`, no biometry.
/// Rust builds the request info, this key signs it, and the issued leaf is
/// added beside it; the identity's persistent reference is what
/// `ProviderSettings.installGenerated` saves, so `PinnedTransport` uses it
/// exactly as an imported PKCS#12 identity. The private key never leaves the
/// Keychain or the Secure Enclave.
enum MobileIdentityKeychain {
    /// Creates the key; returns its public point (SEC1 uncompressed, 65 bytes).
    static func create(tag: String) throws -> Data {
        guard MobileIdentity.validTag(tag) else { throw MobileIdentityError.unavailable }
        if (try? key(tag: tag)) != nil { throw MobileIdentityError.unavailable }
        var accessControl: SecAccessControl?
        if MobileIdentity.keyClass == .secureEnclave {
            accessControl = SecAccessControlCreateWithFlags(nil, MobileIdentity.accessibility,
                                                            MobileIdentity.accessControlFlags, nil)
            guard accessControl != nil else { throw MobileIdentityError.unavailable }
        }
        let attributes = MobileIdentity.keyAttributes(tag: tag, keyClass: MobileIdentity.keyClass,
                                                      accessControl: accessControl)
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            error?.release()
            // No Secure Enclave (a simulator, or a refused token): no secure key storage.
            throw MobileIdentityError.unsafe
        }
        guard let point = publicPoint(key) else {
            delete(tag: tag)
            throw MobileIdentityError.unsafe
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
        guard MobileIdentity.validTag(tag) else { throw MobileIdentityError.unavailable }
        var result: CFTypeRef?
        guard SecItemCopyMatching(MobileIdentity.keyQuery(tag: tag) as CFDictionary, &result) == errSecSuccess,
              let result, CFGetTypeID(result) == SecKeyGetTypeID() else { throw MobileIdentityError.unavailable }
        return (result as! SecKey)
    }

    /// ECDSA with SHA-256 over `message` (the request info); a DER signature.
    static func sign(tag: String, message: Data) throws -> Data {
        guard message.count <= MobileIdentity.maxInfo else { throw MobileIdentityError.unavailable }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(try key(tag: tag), .ecdsaSignatureMessageX962SHA256,
                                                    message as CFData, &error) as Data? else {
            error?.release()
            throw MobileIdentityError.unavailable
        }
        return signature
    }

    /// Adds the issued leaf (which must certify exactly this key) and returns
    /// the identity's persistent reference, resolved back to that leaf.
    static func install(tag: String, certificate der: Data) throws -> Data {
        let key = try key(tag: tag)
        guard der.count <= MobileIdentity.maxCertificate,
              let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let certified = SecCertificateCopyKey(certificate),
              let certifiedPoint = SecKeyCopyExternalRepresentation(certified, nil) as Data?,
              let point = publicPoint(key), certifiedPoint == point,
              let hash = MobileIdentity.publicKeyHash(point: point) else { throw MobileIdentityError.unavailable }
        let status = SecItemAdd(MobileIdentity.certificateAdd(certificate) as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw MobileIdentityError.unavailable }
        var reference: CFTypeRef?
        guard SecItemCopyMatching(MobileIdentity.identityQuery(publicKeyHash: hash) as CFDictionary,
                                  &reference) == errSecSuccess,
              let reference = reference as? Data else { throw MobileIdentityError.unavailable }
        // The saved reference must resolve to this certificate (as the PKCS#12 import checks).
        guard (try? KeychainIdentity.fingerprint(reference)) == KeychainIdentity.fingerprintDER(der) else {
            throw MobileIdentityError.unavailable
        }
        return reference
    }

    /// Removes an abandoned attempt's key and any certificate added for it.
    static func delete(tag: String) {
        guard MobileIdentity.validTag(tag) else { return }
        let hash = (try? key(tag: tag)).flatMap(publicPoint).flatMap { MobileIdentity.publicKeyHash(point: $0) }
        for query in MobileIdentity.discardQueries(tag: tag, publicKeyHash: hash) {
            SecItemDelete(query as CFDictionary)
        }
    }
}
