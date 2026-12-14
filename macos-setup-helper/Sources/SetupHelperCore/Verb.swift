import Foundation

/// The closed verb list of the design (§7). `hello` is a protocol method, not a verb.
public enum Verb: String, CaseIterable, Sendable {
    case status
    case providerSetup = "provider.setup"
    case operatorAdd = "operator.add"
    case tlsCreate = "tls.create"
    case backendInstall = "backend.install"
    case secretStore = "secret.store"
    case companionEnroll = "companion.enroll"
    case companionGrantAdmin = "companion.grant-admin"
    case serviceStart = "service.start"
    case serviceStop = "service.stop"

    /// The verbs this helper version carries out. Every other verb is still
    /// authorized with its right, then refused `not_implemented` (P4 adds them).
    public static let implemented: Set<Verb> = [.status, .providerSetup, .operatorAdd, .serviceStart, .serviceStop]

    /// The one right that guards a verb (§6.2), or nil for `status`.
    /// `tls.create {replace: true}` also needs `disruptive`; that verb lands in P4.
    public var right: Right? {
        switch self {
        case .status: return nil
        case .providerSetup, .operatorAdd: return .provision
        case .tlsCreate, .backendInstall, .secretStore, .companionEnroll: return .credentials
        case .serviceStart: return .service
        case .serviceStop, .companionGrantAdmin: return .disruptive
        }
    }

    /// Whether the verb takes the `secret` file descriptor (§7: only `secret.store`).
    public var takesSecret: Bool { self == .secretStore }
}

/// The refusal classes a reply may carry (§8, plus `caller_refused` and
/// `not_implemented`, added in P2, and `not_installed`/`credentials_incomplete`,
/// added in P3). A reply never carries more than the class.
public enum Refusal: String, CaseIterable, Error, Sendable {
    case canceled
    case denied
    case exists
    case serviceRunning = "service_running"
    case reloginRequired = "relogin_required"
    case operatorMismatch = "operator_mismatch"
    case helperMissing = "helper_missing"
    case helperTooOld = "helper_too_old"
    case companionTooOld = "companion_too_old"
    case callerRefused = "caller_refused"
    case invalidRequest = "invalid_request"
    case rightsTampered = "rights_tampered"
    case notImplemented = "not_implemented"
    /// P3: a verb that needs an installation found no installed receipt.
    case notInstalled = "not_installed"
    /// P3: `service.start` before the state files, the secret and the enrolled companion verify.
    case credentialsIncomplete = "credentials_incomplete"
    case busy
    case `internal`
}

/// Wire constants shared by the helper and its clients.
public enum HelperProtocol {
    public static let version = 1
    public static let machServiceName = "9884BZY594.dev.vaultwarden.companion.setup"
    public static let launchdLabel = "com.cantolla.vaultwarden-access.setup-helper"
    public static let logSubsystem = "com.cantolla.vaultwarden-access.setup-helper"
    public static let maxRequestBytes = 16 * 1024
    public static let externalFormBytes = 32
    /// Exits after this long with no connection and no call in flight (§4.2).
    public static let idleExitSeconds: TimeInterval = 60
}
