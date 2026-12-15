import Foundation

/// `tls.create` (§7): loopback IPs, `.local`/`.localhost` names, the leaf validity,
/// and whether to replace an existing server identity (which also needs `disruptive`).
public struct TLSCreateRequest: Equatable, Sendable {
    public var serverIPs: [String]
    public var serverDNS: [String]
    public var days: Int
    public var replace: Bool
}

/// `backend.install` (§7): the `backend.json` fields. None is a secret
/// (`docs/macos-setup.md`); the client secret goes through `secret.store`.
public struct BackendInstallRequest: Equatable, Sendable {
    public var server: String
    public var email: String
    public var clientID: String
    public var encryptedKey: String
    public var kdfIterations: Int
    public var encryptedPrivateKey: String?
    /// Organization id → encrypted organization key.
    public var orgKeys: [String: String]?
}

/// `companion.enroll` (§7, §7.3): the companion's request and its label. The CSR's
/// contents are checked by the provider, which parses it unprivileged.
public struct CompanionEnrollRequest: Equatable, Sendable {
    public var csrDER: Data
    public var label: String
}

/// A request that passed its verb's exact schema.
public enum VerbRequest: Equatable, Sendable {
    case empty
    case providerSetup
    case serviceStop
    case tlsCreate(TLSCreateRequest)
    case backendInstall(BackendInstallRequest)
    case secretStore
    case companionEnroll(CompanionEnrollRequest)
    case companionGrantAdmin(fingerprint: String)

    /// The rights to obtain, in order (§6.2): the verb's right, plus `disruptive`
    /// for a `tls.create` that replaces the server identity.
    public func rights(_ verb: Verb) -> [Right] {
        guard let right = verb.right else { return [] }
        if case .tlsCreate(let request) = self, request.replace { return [right, .disruptive] }
        return [right]
    }
}

/// The value rules of the P4 requests (§7, "Validation").
public enum CredentialRules {
    public static let loopbackIPs: Set<String> = ["127.0.0.1", "::1"]
    public static let maxDNSNames = 4
    public static let maxCSRBytes = 8 * 1024
    public static let maxLabel = 64
    public static let minKDFIterations = 100_000
    public static let maxKDFIterations = 2_000_000
    public static let maxOrgKeys = 32
    public static let bootstrapRecord = "bootstrap-client-secret"

    static func isPrintable(_ text: String, spaces: Bool) -> Bool {
        text.utf8.allSatisfy { (spaces ? 0x20 : 0x21)...0x7e ~= $0 }
    }

    /// `^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*$` ending in `.local` or `.localhost`.
    public static func isLocalDNSName(_ name: String) -> Bool {
        guard name.utf8.count <= 253, name.hasSuffix(".local") || name.hasSuffix(".localhost") else { return false }
        return name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            (1...63).contains(label.utf8.count)
                && label.utf8.allSatisfy { (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d }
        }
    }

    /// 1-64 printable ASCII, no leading or trailing space (the provider's own rule).
    public static func isLabel(_ label: String) -> Bool {
        (1...maxLabel).contains(label.utf8.count) && isPrintable(label, spaces: true)
            && !label.hasPrefix(" ") && !label.hasSuffix(" ")
    }

    public static func isFingerprint(_ text: String) -> Bool {
        text.utf8.count == 64 && text.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// An https origin with no userinfo, path, query or fragment; the provider's
    /// `vw-access setup backend-json` parses it strictly again.
    public static func isHTTPSOrigin(_ text: String) -> Bool {
        guard text.utf8.count <= 2048, text.hasPrefix("https://"), isPrintable(text, spaces: false) else { return false }
        var authority = Substring(text.dropFirst("https://".count))
        if authority.hasSuffix("/") { authority = authority.dropLast() }
        return !authority.isEmpty && !authority.contains(where: { "/?#@\\".contains($0) })
    }

    /// A type-2 (authenticated) Bitwarden key: `2.iv|data|mac`.
    public static func isType2Key(_ text: String, max: Int) -> Bool {
        text.utf8.count <= max && text.hasPrefix("2.") && isPrintable(text, spaces: false)
            && text.split(separator: "|", omittingEmptySubsequences: false).count == 3
    }
}

/// Exact-schema decoding of the P4 requests.
enum CredentialRequestDecoder {
    /// The object's values when its keys are exactly `required` plus any of `optional`.
    static func fields(_ value: JSON, required: Set<String>, optional: Set<String> = []) -> [String: JSON]? {
        guard let pairs = value.pairs else { return nil }
        let keys = pairs.map(\.0)
        guard Set(keys).count == keys.count, required.isSubset(of: keys),
              Set(keys).isSubset(of: required.union(optional)) else { return nil }
        return Dictionary(uniqueKeysWithValues: pairs)
    }

    static func strings(_ value: JSON?, max: Int) -> [String]? {
        guard let items = value?.array, items.count <= max else { return nil }
        let strings = items.compactMap(\.string)
        return strings.count == items.count && Set(strings).count == strings.count ? strings : nil
    }

    static func tlsCreate(_ value: JSON) -> TLSCreateRequest? {
        guard let fields = fields(value, required: ["server_ips", "server_dns", "days", "replace"]),
              let ips = strings(fields["server_ips"], max: 2), !ips.isEmpty,
              ips.allSatisfy(CredentialRules.loopbackIPs.contains),
              let names = strings(fields["server_dns"], max: CredentialRules.maxDNSNames),
              names.allSatisfy(CredentialRules.isLocalDNSName),
              let days = fields["days"]?.int, (1...825).contains(days),
              let replace = fields["replace"]?.bool else { return nil }
        return TLSCreateRequest(serverIPs: ips, serverDNS: names, days: days, replace: replace)
    }

    static func backendInstall(_ value: JSON) -> BackendInstallRequest? {
        let required: Set<String> = ["server", "email", "client_id", "encrypted_key", "kdf", "kdf_iterations"]
        guard let fields = fields(value, required: required, optional: ["encrypted_private_key", "org_keys"]),
              let server = fields["server"]?.string, CredentialRules.isHTTPSOrigin(server),
              let email = fields["email"]?.string, (3...254).contains(email.utf8.count),
              CredentialRules.isPrintable(email, spaces: false), email.contains("@"),
              let clientID = fields["client_id"]?.string, (1...128).contains(clientID.utf8.count),
              CredentialRules.isPrintable(clientID, spaces: false),
              let key = fields["encrypted_key"]?.string, CredentialRules.isType2Key(key, max: 4096),
              // Argon2id accounts are refused: the provider derives with PBKDF2 only.
              fields["kdf"] == .string("pbkdf2"),
              let iterations = fields["kdf_iterations"]?.int,
              (CredentialRules.minKDFIterations...CredentialRules.maxKDFIterations).contains(iterations) else { return nil }
        var request = BackendInstallRequest(server: server, email: email, clientID: clientID, encryptedKey: key,
                                            kdfIterations: iterations)
        if let privateKey = fields["encrypted_private_key"] {
            guard let text = privateKey.string, CredentialRules.isType2Key(text, max: 8192) else { return nil }
            request.encryptedPrivateKey = text
        }
        if let orgKeys = fields["org_keys"] {
            guard let pairs = orgKeys.pairs, (1...CredentialRules.maxOrgKeys).contains(pairs.count),
                  Set(pairs.map(\.0)).count == pairs.count else { return nil }
            var keys: [String: String] = [:]
            for (id, value) in pairs {
                guard (1...64).contains(id.utf8.count),
                      id.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) || $0 == 0x2d }),
                      let text = value.string, (1...4096).contains(text.utf8.count),
                      CredentialRules.isPrintable(text, spaces: false) else { return nil }
                keys[id] = text
            }
            request.orgKeys = keys
        }
        return request
    }

    static func companionEnroll(_ value: JSON) -> CompanionEnrollRequest? {
        guard let fields = fields(value, required: ["csr_der", "label"]),
              let text = fields["csr_der"]?.string, text.utf8.count <= (CredentialRules.maxCSRBytes + 2) / 3 * 4,
              let der = Data(base64Encoded: text), (1...CredentialRules.maxCSRBytes).contains(der.count),
              der.base64EncodedString() == text,
              let label = fields["label"]?.string, CredentialRules.isLabel(label) else { return nil }
        return CompanionEnrollRequest(csrDER: der, label: label)
    }

    static func grantAdmin(_ value: JSON) -> String? {
        guard let fields = fields(value, required: ["fingerprint_sha256"]),
              let fingerprint = fields["fingerprint_sha256"]?.string, CredentialRules.isFingerprint(fingerprint) else { return nil }
        return fingerprint
    }

    static func secretStore(_ value: JSON) -> Bool {
        guard let fields = fields(value, required: ["record"]) else { return false }
        return fields["record"] == .string(CredentialRules.bootstrapRecord)
    }
}
