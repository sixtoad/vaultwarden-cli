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
            do {
                switch call.method {
                case "reset": result(try Self.reset())
                case "report": result(try Self.report())
                default: result(FlutterMethodNotImplemented)
                }
            } catch {
                // Never error text.
                result(FlutterError(code: "probe_failed", message: nil, details: nil))
            }
        }
    }

    /// The client identity keys of this app (iOS keeps them across a reinstall).
    private static func tags() throws -> [String] {
        let query: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                                    kSecMatchLimit as String: kSecMatchLimitAll, kSecReturnAttributes as String: true]
        var found: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &found)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = found as? [[String: Any]] else { throw MobileIdentityError.unavailable }
        return items.compactMap { ($0[kSecAttrApplicationTag as String] as? Data).map { String(decoding: $0, as: UTF8.self) } }
            .filter(MobileIdentity.validTag)
    }

    /// Deletes this app's keys and saved provider; throws when any is left.
    private static func reset() throws -> Int {
        let old = try tags()
        old.forEach(MobileIdentityKeychain.delete)
        let provider = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("dev.vaultwarden.companionSlice.provider")
        if FileManager.default.fileExists(atPath: provider.path) { try FileManager.default.removeItem(at: provider) }
        guard try tags().isEmpty else { throw MobileIdentityError.unavailable }
        return old.count
    }

    private static func report() throws -> [String: Any] {
        let tags = try tags()
        guard let tag = tags.first else { return ["keys": 0, "level": "none"] }
        guard let key = try? MobileIdentityKeychain.key(tag: tag) else { return ["keys": tags.count, "level": "unknown"] }
        var reply: [String: Any] = ["keys": tags.count, "level": level(key)]
        // A refusal means something only for a key that works.
        guard (try? MobileIdentityKeychain.sign(tag: tag, message: Data("phone identity test".utf8))) != nil else {
            reply["export"] = "not_tested"
            return reply
        }
        // Only whether the private key leaves is reported; any bytes are dropped here.
        var error: Unmanaged<CFError>?
        if SecKeyCopyExternalRepresentation(key, &error) != nil {
            reply["export"] = "exported"
        } else {
            reply["export"] = "refused"
            if let error { reply["exportError"] = CFErrorGetCode(error.takeRetainedValue()) }
        }
        return reply
    }

    private static func level(_ key: SecKey) -> String {
        guard let attributes = SecKeyCopyAttributes(key) as? [String: Any] else { return "unknown" }
        // A software key has no token.
        guard let token = attributes[kSecAttrTokenID as String] else { return "keychain" }
        return token as? String == (kSecAttrTokenIDSecureEnclave as String) ? "secure_enclave" : "unknown"
    }
}
#endif
