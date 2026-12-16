import Foundation

/// The setup helper's XPC interface, as the helper declares it
/// (`macos-setup-helper/Sources/SetupHelperCore/XPCInterface.swift`, design §5.3).
/// The Objective-C name and the selectors must stay identical on both sides.
@objc(VWSetupHelper)
protocol VWSetupHelper {
    func hello(reply: @escaping (String, Int, String) -> Void)
    func call(verb: String, request: Data, authorization: Data, secret: FileHandle?,
              reply: @escaping (Data, String?) -> Void)
}

/// The companion's side of the helper protocol (#107 P5, design §3.10). Pure
/// rules, tested without a helper; `SetupHelperBridge` binds them to XPC.
enum SetupWire {
    /// Design D4: a child of the team-prefixed app group the companion claims.
    static let machServiceName = "9884BZY594.dev.vaultwarden.companion.setup"
    static let appGroup = "9884BZY594.dev.vaultwarden.companion"
    /// The oldest helper protocol this companion speaks (§10.4).
    static let minimumHelperProtocol = 1
    static let maxRequestBytes = 16 * 1024
    static let maxReplyBytes = 1024 * 1024
    /// The only page the wizard opens (§8 step 3): the releases, where the pkg is.
    static let releasePage = URL(string: "https://github.com/sixtoad/vaultwarden-cli/releases/latest")!
    /// The provider's companion listener (`com.cantolla.vaultwarden-accessd.plist.in`).
    static let providerEndpoint = URL(string: "https://127.0.0.1:8443")!

    /// The helper's closed verb list (§7). `status` needs no right.
    static let verbs: Set<String> = ["status", "provider.setup", "operator.add", "tls.create", "backend.install",
                                     "secret.store", "companion.enroll", "companion.grant-admin", "service.start",
                                     "service.stop"]

    /// Every refusal class a reply may carry (§8, §3.7, §3.8), plus the
    /// companion's own transport classes. Anything else is `internal`.
    static let refusals: Set<String> = ["canceled", "denied", "exists", "service_running", "relogin_required",
                                        "operator_mismatch", "helper_missing", "helper_too_old", "companion_too_old",
                                        "caller_refused", "invalid_request", "rights_tampered", "not_implemented",
                                        "not_installed", "credentials_incomplete", "busy", "internal"]

    static func refusal(_ value: String?) -> String? {
        guard let value else { return nil }
        return refusals.contains(value) ? value : "internal"
    }
}

/// A `call` from Flutter: a verb of the closed list, a JSON object of at most
/// 16 KiB, and for `secret.store` (only) the token of a pipe this bridge opened.
struct SetupCallArguments: Equatable {
    let verb: String
    let request: Data
    let pipe: Int?

    init?(_ arguments: Any?) {
        guard let map = arguments as? [String: Any], Set(map.keys).isSubset(of: ["verb", "request", "pipe"]),
              let verb = map["verb"] as? String, SetupWire.verbs.contains(verb),
              let text = map["request"] as? String else { return nil }
        let data = Data(text.utf8)
        guard !data.isEmpty, data.count <= SetupWire.maxRequestBytes,
              (try? JSONSerialization.jsonObject(with: data)) is [String: Any] else { return nil }
        let pipe = map["pipe"] as? Int
        if map["pipe"] != nil && pipe == nil { return nil }
        guard (pipe != nil) == (verb == "secret.store") else { return nil }
        self.verb = verb
        self.request = data
        self.pipe = pipe
    }
}

/// `hello`'s versions against this companion's (§10.4).
enum SetupHello {
    enum Outcome: String, Equatable { case ok, helperTooOld = "helper_too_old", companionTooOld = "companion_too_old" }

    static func evaluate(protocolVersion: Int, minimumCompanion: String, companion: String) -> Outcome {
        guard protocolVersion >= SetupWire.minimumHelperProtocol else { return .helperTooOld }
        guard let floor = SetupVersion(minimumCompanion), let own = SetupVersion(companion) else { return .companionTooOld }
        return own < floor ? .companionTooOld : .ok
    }
}

/// MAJOR.MINOR.PATCH[-PRE], ordered as the helper orders it (`SemanticVersion`).
struct SetupVersion: Comparable {
    let core: [Int]
    let preRelease: String?

    init?(_ text: String) {
        let parts = text.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        let fields = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard fields.count == 3 else { return nil }
        var numbers: [Int] = []
        for field in fields {
            guard !field.isEmpty, field.count <= 9, field.allSatisfy({ $0.isASCII && $0.isNumber }),
                  field == "0" || !field.hasPrefix("0"), let value = Int(field) else { return nil }
            numbers.append(value)
        }
        core = numbers
        preRelease = parts.count == 2 ? String(parts[1]) : nil
        if let preRelease, preRelease.isEmpty { return nil }
    }

    static func < (lhs: SetupVersion, rhs: SetupVersion) -> Bool {
        if lhs.core != rhs.core { return lhs.core.lexicographicallyPrecedes(rhs.core) }
        switch (lhs.preRelease, rhs.preRelease) {
        case (nil, _): return false
        case (_, nil): return true
        case let (left?, right?): return left < right
        }
    }
}

/// One HTTPS exchange the Rust core built (§8 step 2): only https, GET or a
/// form POST, no redirect, at most 16 KiB out and 1 MiB back.
struct SetupFetch: Equatable {
    let method: String
    let url: URL
    let authorization: String
    let contentType: String
    let body: Data

    init?(_ arguments: Any?) {
        guard let map = arguments as? [String: Any],
              Set(map.keys) == ["method", "url", "authorization", "contentType", "body"],
              let method = map["method"] as? String, ["GET", "POST"].contains(method),
              let text = map["url"] as? String, text.utf8.count <= 2048, let url = URL(string: text),
              url.scheme == "https", let host = url.host, !host.isEmpty, url.user == nil, url.password == nil,
              url.fragment == nil,
              let authorization = map["authorization"] as? String, authorization.utf8.count <= 8192,
              authorization.isEmpty || authorization.hasPrefix("Bearer "),
              // Printable ASCII only: no header injection ("\r\n" is one Swift Character).
              authorization.utf8.allSatisfy({ (0x20...0x7e).contains($0) }),
              let contentType = map["contentType"] as? String,
              let body = SetupFetch.bytes(map["body"]), body.count <= SetupWire.maxRequestBytes else { return nil }
        switch method {
        case "GET": guard body.isEmpty, contentType.isEmpty else { return nil }
        default: guard contentType == "application/x-www-form-urlencoded", !body.isEmpty else { return nil }
        }
        self.method = method
        self.url = url
        self.authorization = authorization
        self.contentType = contentType
        self.body = body
    }

    private static func bytes(_ value: Any?) -> Data? {
        if let data = value as? Data { return data }
        if let array = value as? [UInt8] { return Data(array) }
        return nil
    }
}

/// Step 1's prerequisites (§8): Apple Silicon and macOS 14 or later (Q7).
enum SetupEnvironment {
    static let minimumMacOS = 14

    static func supported(arm64: Bool, macOSMajor: Int) -> Bool { arm64 && macOSMajor >= minimumMacOS }
}
