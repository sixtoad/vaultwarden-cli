import CryptoKit
import Foundation
import Security
import XCTest
@testable import MobileContract

/// The pairing identity's Keychain queries and closed schemas (design
/// `mobile-guided-pairing.md` §4.3, §8.1), checked on the macOS host without
/// touching a Keychain. Whether URLSession client authentication works with a
/// Secure Enclave key is on-device checklist item 5 (MQ4).
final class MobileIdentityContractTests: XCTestCase {
    private let id = "0123456789abcdef0123456789abcdef"
    private let tag = "dev.vaultwarden.companion.client-identity.000102030405060708090a0b0c0d0e0f"

    func testTheDefaultBuildUsesTheSecureEnclave() {
        XCTAssertEqual(MobileIdentity.keyClass, .secureEnclave)
    }

    func testTagsAreTheSharedPrefixAndRandomHex() {
        XCTAssertEqual(MobileIdentity.tag(random: Data(0..<16)), tag)
        XCTAssertNil(MobileIdentity.tag(random: Data(0..<15)))
        XCTAssertTrue(MobileIdentity.validTag(tag))
        XCTAssertFalse(MobileIdentity.validTag(tag.uppercased()))
        XCTAssertFalse(MobileIdentity.validTag(String(tag.dropLast())))
        // A PKCS#12 import's tag/alias ends in a 64-hex fingerprint: never a generated one.
        XCTAssertFalse(MobileIdentity.validTag(MobileIdentity.tagPrefix + String(repeating: "a", count: 64)))
        XCTAssertFalse(MobileIdentity.validTag("dev.vaultwarden.companion.approval-v2.key." + String(repeating: "a", count: 32)))
    }

    func testSecureEnclaveKeyAttributes() throws {
        let control = try XCTUnwrap(SecAccessControlCreateWithFlags(nil, MobileIdentity.accessibility,
                                                                    MobileIdentity.accessControlFlags, nil))
        let attributes = MobileIdentity.keyAttributes(tag: tag, keyClass: .secureEnclave, accessControl: control)
        XCTAssertEqual(attributes[kSecAttrKeyType as String] as? String, kSecAttrKeyTypeECSECPrimeRandom as String)
        XCTAssertEqual(attributes[kSecAttrKeySizeInBits as String] as? Int, 256)
        XCTAssertEqual(attributes[kSecAttrTokenID as String] as? String, kSecAttrTokenIDSecureEnclave as String)
        let key = try XCTUnwrap(attributes[kSecPrivateKeyAttrs as String] as? [String: Any])
        XCTAssertEqual(key[kSecAttrIsPermanent as String] as? Bool, true)
        XCTAssertEqual(key[kSecAttrApplicationTag as String] as? Data, Data(tag.utf8))
        XCTAssertNotNil(key[kSecAttrAccessControl as String])
        // The access control carries the accessibility; nothing else may.
        XCTAssertNil(key[kSecAttrAccessible as String])
        XCTAssertNil(attributes[kSecAttrAccessible as String])
        XCTAssertNil(key[kSecAttrSynchronizable as String])
        XCTAssertEqual(Set(attributes.keys), [kSecAttrKeyType as String, kSecAttrKeySizeInBits as String,
                                              kSecAttrTokenID as String, kSecPrivateKeyAttrs as String])
    }

    func testTheKeyIsUnlockedThisDeviceOnlyWithNoBiometryOrPasscode() {
        XCTAssertEqual(MobileIdentity.accessibility as String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        XCTAssertEqual(MobileIdentity.accessControlFlags, [.privateKeyUsage])
        let userFlags: [SecAccessControlCreateFlags] = [.biometryAny, .biometryCurrentSet, .userPresence,
                                                        .devicePasscode, .applicationPassword]
        for flag in userFlags {
            XCTAssertTrue(MobileIdentity.accessControlFlags.isDisjoint(with: flag), "\(flag.rawValue)")
        }
    }

    func testOnlyAMissingSecureEnclaveIsUnsafe() {
        XCTAssertEqual(MobileIdentity.creationFailure(keyClass: .secureEnclave, secureEnclaveAvailable: false), .unsafe)
        XCTAssertEqual(MobileIdentity.creationFailure(keyClass: .secureEnclave, secureEnclaveAvailable: true), .unavailable)
        XCTAssertEqual(MobileIdentity.creationFailure(keyClass: .keychain, secureEnclaveAvailable: false), .unavailable)
        XCTAssertEqual(MobileIdentity.creationFailure(keyClass: .keychain, secureEnclaveAvailable: true), .unavailable)
    }

    /// The attributes only: whether iOS enforces `kSecAttrIsExtractable` on a
    /// software key is UV (design §10.1), so nothing claims it does.
    func testTheKeychainFallbackAttributes() throws {
        let attributes = MobileIdentity.keyAttributes(tag: tag, keyClass: .keychain, accessControl: nil)
        XCTAssertNil(attributes[kSecAttrTokenID as String])
        let key = try XCTUnwrap(attributes[kSecPrivateKeyAttrs as String] as? [String: Any])
        XCTAssertEqual(key[kSecAttrIsExtractable as String] as? Bool, false)
        XCTAssertEqual(key[kSecAttrAccessible as String] as? String, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        XCTAssertNil(key[kSecAttrAccessControl as String])
        XCTAssertNil(key[kSecAttrSynchronizable as String])
    }

    func testLookupInstallAndDiscardQueries() throws {
        let key = MobileIdentity.keyQuery(tag: tag)
        XCTAssertEqual(key[kSecClass as String] as? String, kSecClassKey as String)
        XCTAssertEqual(key[kSecAttrKeyClass as String] as? String, kSecAttrKeyClassPrivate as String)
        XCTAssertEqual(key[kSecAttrApplicationTag as String] as? Data, Data(tag.utf8))
        XCTAssertEqual(key[kSecReturnRef as String] as? Bool, true)

        let point = Data([0x04] + [UInt8](repeating: 7, count: 64))
        let hash = try XCTUnwrap(MobileIdentity.publicKeyHash(point: point))
        XCTAssertEqual(hash, Data(Insecure.SHA1.hash(data: point)))
        XCTAssertNil(MobileIdentity.publicKeyHash(point: point.dropLast()))
        XCTAssertNil(MobileIdentity.publicKeyHash(point: Data([0x02]) + point.dropFirst()))

        let identity = MobileIdentity.identityQuery(publicKeyHash: hash)
        XCTAssertEqual(identity[kSecClass as String] as? String, kSecClassIdentity as String)
        XCTAssertEqual(identity[kSecAttrPublicKeyHash as String] as? Data, hash)
        XCTAssertEqual(identity[kSecReturnPersistentRef as String] as? Bool, true)
        // Every identity of the key, so the install picks the one whose leaf is the issued certificate.
        XCTAssertEqual(identity[kSecMatchLimit as String] as? String, kSecMatchLimitAll as String)
        XCTAssertEqual(identity.count, 4)

        let discard = MobileIdentity.discardQueries(tag: tag, publicKeyHash: hash)
        XCTAssertEqual(discard.count, 2)
        XCTAssertEqual(discard[0][kSecClass as String] as? String, kSecClassKey as String)
        XCTAssertEqual(discard[0][kSecAttrApplicationTag as String] as? Data, Data(tag.utf8))
        XCTAssertEqual(discard[1][kSecClass as String] as? String, kSecClassCertificate as String)
        XCTAssertEqual(discard[1][kSecAttrPublicKeyHash as String] as? Data, hash)
        // Without the key there is no hash: only the tag's key is deleted, never every certificate.
        XCTAssertEqual(MobileIdentity.discardQueries(tag: tag, publicKeyHash: nil).count, 1)
    }

    func testCreateAndDiscardTakeExactlyAPairingId() {
        XCTAssertEqual(MobileIdentity.pairingID(["pairingId": id]), id)
        XCTAssertNil(MobileIdentity.pairingID(["pairingId": id, "extra": 1]))
        XCTAssertNil(MobileIdentity.pairingID(["pairingId": id.uppercased()]))
        XCTAssertNil(MobileIdentity.pairingID(["pairingId": String(id.dropLast())]))
        XCTAssertNil(MobileIdentity.pairingID(["pairingId": 7]))
        XCTAssertNil(MobileIdentity.pairingID(id))
        XCTAssertNil(MobileIdentity.pairingID(nil))
    }

    func testSignTakesExactlyAPairingIdAndADerInfo() {
        let info = Data([0x30, 0x03, 0x02, 0x01, 0x00])
        XCTAssertEqual(MobileIdentity.signRequest(["pairingId": id, "info": info]),
                       MobileIdentity.SignRequest(pairingID: id, info: info))
        XCTAssertNil(MobileIdentity.signRequest(["pairingId": id, "info": info, "label": "x"]))
        XCTAssertNil(MobileIdentity.signRequest(["pairingId": id, "info": Data()]))
        XCTAssertNil(MobileIdentity.signRequest(["pairingId": id, "info": Data([0x31, 0])]))
        XCTAssertNil(MobileIdentity.signRequest(["pairingId": id, "info": Data(repeating: 0x30, count: 4097)]))
        XCTAssertNil(MobileIdentity.signRequest(["pairingId": id, "info": "MAMCAQA="]))
    }

    func testInstallTakesExactlyItsSixArguments() {
        let args: [String: Any] = ["pairingId": id, "certificate": Data([0x30]), "ca": Data([0x30]),
                                   "endpoint": "https://192.168.1.10:8443", "pin": String(repeating: "a", count: 64),
                                   "label": "Linux laptop"]
        XCTAssertEqual(MobileIdentity.installRequest(args)?.label, "Linux laptop")
        func with(_ key: String, _ value: Any?) -> [String: Any] {
            var copy = args
            copy[key] = value
            return copy
        }
        XCTAssertNil(MobileIdentity.installRequest(with("label", nil)))
        XCTAssertNil(MobileIdentity.installRequest(with("passphrase", "x")))
        XCTAssertNil(MobileIdentity.installRequest(with("pin", String(repeating: "A", count: 64))))
        XCTAssertNil(MobileIdentity.installRequest(with("certificate", Data())))
        XCTAssertNil(MobileIdentity.installRequest(with("certificate", Data(count: 16_385))))
        XCTAssertNil(MobileIdentity.installRequest(with("ca", Data(count: 65_537))))
        XCTAssertNil(MobileIdentity.installRequest(with("endpoint", "https://" + String(repeating: "a", count: 2048))))
        for label in ["", " lead", "trail ", String(repeating: "L", count: 65), "tab\t", "café"] {
            XCTAssertNil(MobileIdentity.installRequest(with("label", label)), label)
        }
        XCTAssertNotNil(MobileIdentity.installRequest(with("label", String(repeating: "L", count: 64))))
    }

    func testOneAttemptAtATime() {
        var pending = MobilePendingIdentity()
        let other = String(repeating: "f", count: 32)
        XCTAssertTrue(pending.begin(id, tag: "a"))
        XCTAssertFalse(pending.begin(other, tag: "b"))
        XCTAssertNil(pending.tag(other))
        XCTAssertEqual(pending.tag(id), "a")
        XCTAssertNil(pending.end(other))
        XCTAssertEqual(pending.end(id), "a")
        XCTAssertNil(pending.tag(id))
        XCTAssertNil(pending.end(id))
        XCTAssertTrue(pending.begin(other, tag: "b"))
    }

    func testFailuresCarryOnlyClosedCodes() {
        XCTAssertEqual(MobileIdentityError.unavailable.code, "provider_identity_unavailable")
        XCTAssertEqual(MobileIdentityError.unsafe.code, "provider_identity_unsafe")
    }
}
