#if COMPANION_IDENTITY_DEVICE_TEST
import Flutter
import Foundation
import Security

/// The phone identity device test's helper (design §10.1): what only native
/// code can say about the stored key. The file is empty unless
/// `scripts/phone-identity-test-ios.sh` sets its build condition, and that
/// script also gives the app its own bundle id, so the Keychain items here are
/// the test app's own. Replies carry words and counts, never key bytes.
@MainActor final class MobileIdentityDeviceTest {
    private let channel: FlutterMethodChannel

    init(messenger: FlutterBinaryMessenger) {
        channel = FlutterMethodChannel(name: "dev.vaultwarden.companionSlice/identityTest", binaryMessenger: messenger)
        channel.setMethodCallHandler { call, result in
            // Refuse in an app that is not the test app, whatever its build set.
            guard Bundle.main.bundleIdentifier?.hasSuffix(".identitytest") == true else {
                result(FlutterMethodNotImplemented)
                return
            }
            switch call.method {
            case "reset": result(Self.reset())
            case "report": result(Self.report())
            default: result(FlutterMethodNotImplemented)
            }
        }
    }

    /// The client identity keys of this app (iOS keeps them across a reinstall).
    private static func tags() -> [String] {
        let query: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                                    kSecMatchLimit as String: kSecMatchLimitAll, kSecReturnAttributes as String: true]
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess,
              let items = found as? [[String: Any]] else { return [] }
        return items.compactMap { ($0[kSecAttrApplicationTag as String] as? Data).map { String(decoding: $0, as: UTF8.self) } }
            .filter(MobileIdentity.validTag)
    }

    private static func reset() -> Int {
        let old = tags()
        old.forEach(MobileIdentityKeychain.delete)
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.removeItem(at: support.appendingPathComponent("dev.vaultwarden.companionSlice.provider"))
        return old.count
    }

    private static func report() -> [String: Any] {
        let tags = tags()
        guard let tag = tags.first, let key = try? MobileIdentityKeychain.key(tag: tag) else {
            return ["keys": tags.count, "level": "none"]
        }
        let token = (SecKeyCopyAttributes(key) as? [String: Any])?[kSecAttrTokenID as String] as? String
        // Only whether the private key leaves is reported; any bytes are dropped here.
        var error: Unmanaged<CFError>?
        let exported = SecKeyCopyExternalRepresentation(key, &error) != nil
        error?.release()
        return ["keys": tags.count,
                "level": token == (kSecAttrTokenIDSecureEnclave as String) ? "secure_enclave" : "keychain",
                "export": exported ? "exported" : "refused"]
    }
}
#endif
