import CryptoKit
import Foundation
import Security
import SetupHelperCore
import SystemConfiguration

/// §5.1 steps 2-3 for one message: everything is read from the connection's audit
/// token, never its PID. The system already checked `CallerRequirement.text`
/// before the connection resumed; this re-checks it strictly, per message.
final class SecCallerVerifier: CallerVerifier {
    private weak var connection: NSXPCConnection?

    init(connection: NSXPCConnection) {
        self.connection = connection
    }

    func facts() throws -> CallerFacts {
        guard let connection else { throw AuthorizationError(status: errSecInvalidValue) }
        var token = try Self.auditToken(of: connection)
        let tokenData = Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)
        var code: SecCode?
        var status = SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &code)
        guard status == errSecSuccess, let code else { throw AuthorizationError(status: status) }
        var requirement: SecRequirement?
        status = SecRequirementCreateWithString(CallerRequirement.text as CFString, [], &requirement)
        guard status == errSecSuccess, let requirement else { throw AuthorizationError(status: status) }
        let valid = SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess
        var staticCode: SecStaticCode?
        status = SecCodeCopyStaticCode(code, [], &staticCode)
        guard status == errSecSuccess, let staticCode else { throw AuthorizationError(status: status) }
        var information: CFDictionary?
        status = SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
        guard status == errSecSuccess, let info = information as? [String: Any] else { throw AuthorizationError(status: status) }
        let plist = info[kSecCodeInfoPList as String] as? [String: Any]
        let cdhash = info[kSecCodeInfoUnique as String] as? Data ?? Data()
        let euid = audit_token_to_euid(token)
        return CallerFacts(
            satisfiesRequirement: valid,
            teamID: info[kSecCodeInfoTeamIdentifier as String] as? String,
            identifier: info[kSecCodeInfoIdentifier as String] as? String,
            shortVersion: plist?["CFBundleShortVersionString"] as? String,
            effectiveUID: euid,
            inConsoleSession: Self.consoleSession(asid: audit_token_to_asid(token), euid: euid),
            cdhashDigest: SHA256.hash(data: cdhash).map { String(format: "%02x", $0) }.joined())
    }

    /// `NSXPCConnection.auditToken` is not public API; it has been stable since
    /// 10.7 and is what Apple DTS points to (design §5.1, TV).
    private static func auditToken(of connection: NSXPCConnection) throws -> audit_token_t {
        guard let value = connection.value(forKey: "auditToken") as? NSValue else {
            throw AuthorizationError(status: errSecInvalidValue)
        }
        var token = audit_token_t()
        value.getValue(&token, size: MemoryLayout<audit_token_t>.size)
        return token
    }

    /// The caller's audit session is a local GUI session of the console user (TV:
    /// `SessionGetInfo` on another process's session id, from a root daemon).
    private static func consoleSession(asid: au_asid_t, euid: uid_t) -> Bool {
        var session = SecuritySessionId(bitPattern: asid)
        var attributes = SessionAttributeBits()
        guard SessionGetInfo(session, &session, &attributes) == errSecSuccess else { return false }
        guard attributes.contains(.sessionHasGraphicAccess), !attributes.contains(.sessionIsRemote) else { return false }
        var consoleUID: uid_t = 0
        guard SCDynamicStoreCopyConsoleUser(nil, &consoleUID, nil) != nil else { return false }
        return consoleUID == euid
    }
}
