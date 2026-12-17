import Foundation

/// The CLI flags of the P4 verbs (§9). They build the same request object XPC
/// carries, which then goes through the same decoder: the CLI accepts nothing XPC
/// would refuse. No flag takes a secret; `secret.store` reads it on the provider's
/// own stdin (a terminal prompt without echo, or a pipe).
public struct UsageError: Error, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
}

enum CLIRequests {
    static let usage = """
               sudo vw-setup-helper tls.create [--server-ip IP]... [--server-dns NAME.local]... [--days N] [--replace]
               sudo vw-setup-helper backend.install --server URL --email E --client-id ID --encrypted-key KEY \\
                    --kdf pbkdf2 --kdf-iterations N [--encrypted-private-key KEY]
               sudo vw-setup-helper secret.store            (the client secret on stdin, never an argument)
               sudo vw-setup-helper companion.enroll --csr-base64 DER-BASE64 --label LABEL
               sudo vw-setup-helper companion.grant-admin --fingerprint SHA256-HEX
        """

    static let defaultDays = 397

    /// The flags each verb takes; `true` when the flag has a value, the second set is repeatable.
    private static let flags: [Verb: (valued: [String: Bool], repeatable: Set<String>)] = [
        .tlsCreate: (["--server-ip": true, "--server-dns": true, "--days": true, "--replace": false], ["--server-ip", "--server-dns"]),
        .backendInstall: (["--server": true, "--email": true, "--client-id": true, "--encrypted-key": true, "--kdf": true,
                           "--kdf-iterations": true, "--encrypted-private-key": true], []),
        .secretStore: ([:], []),
        .companionEnroll: (["--csr-base64": true, "--label": true], []),
        .companionGrantAdmin: (["--fingerprint": true], []),
    ]

    static func takesFlags(_ verb: Verb) -> Bool { flags[verb] != nil }

    /// The request, or a usage message naming the problem (never the value).
    static func request(_ verb: Verb, _ arguments: [String]) -> Result<VerbRequest, UsageError> {
        guard let spec = flags[verb] else { return .failure(UsageError("\(verb.rawValue) takes no options")) }
        var values: [String: [String]] = [:]
        var index = 0
        while index < arguments.count {
            let flag = arguments[index]
            guard let valued = spec.valued[flag] else { return .failure(UsageError("\(verb.rawValue): unknown option \(flag)")) }
            if values[flag] != nil && !spec.repeatable.contains(flag) { return .failure(UsageError("\(verb.rawValue): \(flag) given twice")) }
            if valued {
                guard index + 1 < arguments.count else { return .failure(UsageError("\(verb.rawValue): \(flag) needs a value")) }
                values[flag, default: []].append(arguments[index + 1])
                index += 2
            } else {
                values[flag, default: []].append("")
                index += 1
            }
        }
        let one = { (flag: String) in values[flag]?.first }
        let object: JSON
        switch verb {
        case .tlsCreate:
            guard let days = one("--days").map({ Int($0) }) ?? defaultDays else { return .failure(UsageError("tls.create: --days takes a number")) }
            object = .object([("server_ips", .array((values["--server-ip"] ?? ["127.0.0.1"]).map(JSON.string))),
                              ("server_dns", .array((values["--server-dns"] ?? []).map(JSON.string))),
                              ("days", .int(days)), ("replace", .bool(values["--replace"] != nil))])
        case .backendInstall:
            let required = ["--server", "--email", "--client-id", "--encrypted-key", "--kdf", "--kdf-iterations"]
            if let missing = required.first(where: { values[$0] == nil }) { return .failure(UsageError("backend.install: \(missing) is required")) }
            guard let iterations = Int(one("--kdf-iterations")!) else { return .failure(UsageError("backend.install: --kdf-iterations takes a number")) }
            var pairs: [(String, JSON)] = [("server", .string(one("--server")!)), ("email", .string(one("--email")!)),
                                           ("client_id", .string(one("--client-id")!)), ("encrypted_key", .string(one("--encrypted-key")!)),
                                           ("kdf", .string(one("--kdf")!)), ("kdf_iterations", .int(iterations))]
            if let key = one("--encrypted-private-key") { pairs.append(("encrypted_private_key", .string(key))) }
            object = .object(pairs)
        case .secretStore:
            object = .object([("record", .string(CredentialRules.bootstrapRecord))])
        case .companionEnroll:
            guard let csr = one("--csr-base64"), let label = one("--label") else {
                return .failure(UsageError("companion.enroll: --csr-base64 and --label are required"))
            }
            object = .object([("csr_der", .string(csr)), ("label", .string(label))])
        case .companionGrantAdmin:
            guard let fingerprint = one("--fingerprint") else { return .failure(UsageError("companion.grant-admin: --fingerprint is required")) }
            object = .object([("fingerprint_sha256", .string(fingerprint))])
        default:
            return .failure(UsageError("\(verb.rawValue) takes no options"))
        }
        guard let request = RequestDecoder.decode(verb, object) else {
            return .failure(UsageError("\(verb.rawValue): the values do not meet the request rules (docs/design/macos-setup-helper.md §7)"))
        }
        return .success(request)
    }
}
