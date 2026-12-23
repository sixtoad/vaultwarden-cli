import CryptoKit
import Foundation
import Security

/// Where the phone's mTLS key lives (design `mobile-guided-pairing.md` MQ4).
/// Decided per build: (a) the Secure Enclave if on-device checklist item 5
/// shows URLSession client authentication works with it, else (b) a Keychain
/// software key, this device only (whether iOS honours its
/// `kSecAttrIsExtractable = false` is UV, checked on a device). The default
/// build is (a); the Swift active compilation condition
/// `COMPANION_IDENTITY_KEYCHAIN_KEY` builds (b) (design §10.1 gives the
/// `xcodebuild` override). There is no run-time fallback: a phone without a
/// Secure Enclave refuses the pairing in an (a) build.
enum MobileIdentityKeyClass: String {
    case secureEnclave, keychain
}

/// Closed identity failures; the channel reply carries only the code.
enum MobileIdentityError: Error, Equatable {
    case unavailable, unsafe
    var code: String {
        switch self {
        case .unavailable: return "provider_identity_unavailable"
        case .unsafe: return "provider_identity_unsafe"
        }
    }
}

/// The pairing identity's rules (design §4.3), free of UIKit and Flutter so
/// `swift test` checks them on the macOS host. `MobileIdentityKeychain` (iOS
/// Runner only) runs these queries against the real Keychain.
enum MobileIdentity {
    #if COMPANION_IDENTITY_KEYCHAIN_KEY
    static let keyClass = MobileIdentityKeyClass.keychain
    #else
    static let keyClass = MobileIdentityKeyClass.secureEnclave
    #endif

    /// Shared with Android (`ClientIdentity.ALIAS_PREFIX`), and with the
    /// reinstall sweep (M3) that removes this app's leftover keys.
    static let tagPrefix = "dev.vaultwarden.companion.client-identity."
    static let label = "Vaultwarden Access companion"
    static let maxInfo = 4096, maxCertificate = 16_384, maxCA = 65_536

    /// A generated tag: the prefix and 128 random bits (32 lowercase hex).
    static func tag(random: Data) -> String? {
        guard random.count == 16 else { return nil }
        return tagPrefix + hex(random)
    }

    static func validTag(_ tag: String) -> Bool {
        tag.hasPrefix(tagPrefix) && lowerHex(String(tag.dropFirst(tagPrefix.count)), count: 32)
    }

    static func validPairingID(_ id: String) -> Bool { lowerHex(id, count: 32) }

    /// The provider label rule (`companion/rust/src/setup/csr.rs` `valid_label`).
    static func validLabel(_ label: String) -> Bool {
        (1...64).contains(label.utf8.count) && label.utf8.allSatisfy { (0x20...0x7e).contains($0) }
            && !label.hasPrefix(" ") && !label.hasSuffix(" ")
    }

    // MARK: Closed argument schemas (byte values already converted to Data)

    struct SignRequest: Equatable { let pairingID: String; let info: Data }
    struct InstallRequest: Equatable {
        let pairingID: String, certificate: Data, ca: Data, endpoint: String, pin: String, label: String
    }

    /// `identityCreate` and `identityDiscard`: exactly `{pairingId}`.
    static func pairingID(_ arguments: Any?) -> String? {
        guard let map = arguments as? [String: Any], Set(map.keys) == ["pairingId"],
              let id = map["pairingId"] as? String, validPairingID(id) else { return nil }
        return id
    }

    /// `identitySign`: exactly `{pairingId, info}`; the info is a DER SEQUENCE.
    static func signRequest(_ arguments: Any?) -> SignRequest? {
        guard let map = arguments as? [String: Any], Set(map.keys) == ["pairingId", "info"],
              let id = map["pairingId"] as? String, validPairingID(id),
              let info = map["info"] as? Data, !info.isEmpty, info.count <= maxInfo, info.first == 0x30 else { return nil }
        return SignRequest(pairingID: id, info: info)
    }

    /// `identityInstall`: exactly `{pairingId, certificate, ca, endpoint, pin, label}`.
    static func installRequest(_ arguments: Any?) -> InstallRequest? {
        guard let map = arguments as? [String: Any],
              Set(map.keys) == ["pairingId", "certificate", "ca", "endpoint", "pin", "label"],
              let id = map["pairingId"] as? String, validPairingID(id),
              let certificate = map["certificate"] as? Data, !certificate.isEmpty, certificate.count <= maxCertificate,
              let ca = map["ca"] as? Data, !ca.isEmpty, ca.count <= maxCA,
              let endpoint = map["endpoint"] as? String, endpoint.utf8.count <= 2048,
              let pin = map["pin"] as? String, lowerHex(pin, count: 64),
              let label = map["label"] as? String, validLabel(label) else { return nil }
        return InstallRequest(pairingID: id, certificate: certificate, ca: ca, endpoint: endpoint, pin: pin, label: label)
    }

    // MARK: Keychain queries

    /// `.privateKeyUsage` only: no biometry and no passcode. The key is the
    /// transport credential, not an approval factor.
    static let accessControlFlags: SecAccessControlCreateFlags = [.privateKeyUsage]
    static let accessibility = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

    /// `SecKeyCreateRandomKey` attributes for [keyClass]. The Secure Enclave
    /// key takes its accessibility from `accessControl`
    /// (`accessibility` + [accessControlFlags]); the software key carries it
    /// directly and asks not to be extractable, which nothing here relies on:
    /// iOS may not enforce it for a software key (UV, design §10.1).
    static func keyAttributes(tag: String, keyClass: MobileIdentityKeyClass, accessControl: SecAccessControl?) -> [String: Any] {
        var privateKey: [String: Any] = [kSecAttrIsPermanent as String: true,
                                         kSecAttrApplicationTag as String: Data(tag.utf8),
                                         kSecAttrLabel as String: label]
        var attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                                         kSecAttrKeySizeInBits as String: 256]
        switch keyClass {
        case .secureEnclave:
            attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
            if let accessControl { privateKey[kSecAttrAccessControl as String] = accessControl }
        case .keychain:
            privateKey[kSecAttrIsExtractable as String] = false
            privateKey[kSecAttrAccessible as String] = accessibility
        }
        attributes[kSecPrivateKeyAttrs as String] = privateKey
        return attributes
    }

    /// The private key a tag names.
    static func keyQuery(tag: String) -> [String: Any] {
        [kSecClass as String: kSecClassKey, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
         kSecAttrApplicationTag as String: Data(tag.utf8), kSecReturnRef as String: true]
    }

    /// The issued leaf, added beside the key, this device only.
    static func certificateAdd(_ certificate: SecCertificate) -> [String: Any] {
        [kSecClass as String: kSecClassCertificate, kSecValueRef as String: certificate,
         kSecAttrAccessible as String: accessibility, kSecAttrLabel as String: label]
    }

    /// The identity the Keychain forms from that leaf and the key: its
    /// persistent reference is what `ProviderSettings` saves, as for the
    /// PKCS#12 identity.
    /// Every identity of that key: the install keeps the one whose leaf is
    /// exactly the issued certificate (an earlier leaf of the same key, a
    /// duplicate add, never stands in for it).
    static func identityQuery(publicKeyHash: Data) -> [String: Any] {
        [kSecClass as String: kSecClassIdentity, kSecAttrPublicKeyHash as String: publicKeyHash,
         kSecMatchLimit as String: kSecMatchLimitAll, kSecReturnPersistentRef as String: true]
    }

    /// A failed `SecKeyCreateRandomKey`: `unsafe` ("no secure key storage")
    /// only when an (a) build runs where there is no Secure Enclave;
    /// anything else is `unavailable`.
    static func creationFailure(keyClass: MobileIdentityKeyClass, secureEnclaveAvailable: Bool) -> MobileIdentityError {
        keyClass == .secureEnclave && !secureEnclaveAvailable ? .unsafe : .unavailable
    }

    /// What an abandoned attempt leaves: its key, and a certificate if one
    /// was added before the install failed.
    static func discardQueries(tag: String, publicKeyHash: Data?) -> [[String: Any]] {
        var queries: [[String: Any]] = [[kSecClass as String: kSecClassKey,
                                         kSecAttrApplicationTag as String: Data(tag.utf8)]]
        if let publicKeyHash {
            queries.append([kSecClass as String: kSecClassCertificate, kSecAttrPublicKeyHash as String: publicKeyHash])
        }
        return queries
    }

    /// The Keychain's key identity: SHA-1 of the public point (a key's
    /// `kSecAttrApplicationLabel`, a certificate's `kSecAttrPublicKeyHash`).
    static func publicKeyHash(point: Data) -> Data? {
        guard point.count == 65, point.first == 0x04 else { return nil }
        return Data(Insecure.SHA1.hash(data: point))
    }

    private static func lowerHex(_ value: String, count: Int) -> Bool {
        value.utf8.count == count && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    private static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
}

/// The one pairing identity in progress (pairing id and tag), in memory. A
/// key whose process died before `identityInstall` is left for the
/// reinstall sweep (design §7, M3). Every identity call runs to completion on
/// the main actor (none awaits), so no call on the attempt overlaps another;
/// the lifecycle is Android's `PendingIdentity` (`docs/mobile-clients.md`).
struct MobilePendingIdentity {
    private var pairingID: String?
    private var tag: String?

    mutating func begin(_ id: String, tag newTag: String) -> Bool {
        guard pairingID == nil else { return false }
        pairingID = id
        tag = newTag
        return true
    }

    func tag(_ id: String) -> String? { id == pairingID ? tag : nil }

    mutating func end(_ id: String) -> String? {
        guard id == pairingID else { return nil }
        defer { pairingID = nil; tag = nil }
        return tag
    }
}
