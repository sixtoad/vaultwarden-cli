import Foundation
@testable import SetupHelperCore

func companionFacts(team: String? = CallerRequirement.teamID, identifier: String? = CallerRequirement.companionIdentifier,
                    version: String? = "0.7.0", uid: UInt32 = 501, console: Bool = true,
                    valid: Bool = true) -> CallerFacts {
    CallerFacts(satisfiesRequirement: valid, teamID: team, identifier: identifier, shortVersion: version,
                effectiveUID: uid, inConsoleSession: console, cdhashDigest: String(repeating: "ab", count: 32))
}

final class FakeVerifier: CallerVerifier {
    var result: Result<CallerFacts, Error>
    init(_ facts: CallerFacts = companionFacts()) { result = .success(facts) }
    func facts() throws -> CallerFacts { try result.get() }
}

final class FakeAuthorizer: Authorizer {
    var outcome: AuthorizationOutcome = .granted
    private(set) var asked: [(Right, Data)] = []
    /// When set, `authorize` waits on it: lets a test hold a call in flight.
    var gate: DispatchSemaphore?
    var entered: DispatchSemaphore?

    func authorize(_ right: Right, externalForm: Data) -> AuthorizationOutcome {
        asked.append((right, externalForm))
        entered?.signal()
        gate?.wait()
        return outcome
    }
}

struct FakeProbe: SystemProbe {
    var result: Result<Data?, Error> = .success(nil)
    func receipt() throws -> Data? { try result.get() }
}

final class FakeLog: HelperLog {
    private(set) var entries: [LogEntry] = []
    func record(_ entry: LogEntry) { entries.append(entry) }
}

final class FakeSecret: SecretChannel {
    private(set) var closed = 0
    var fileDescriptor: Int32 = 42
    func close() { closed += 1 }
}

final class FakeDatabase: RightsDatabase {
    var rights: [String: [String: Any]] = [:]
    var failWrites = false

    func read(_ name: String) throws -> [String: Any]? { rights[name] }

    /// Stores what authd stores: the rule plus the prompt under `default-prompt`, and its own bookkeeping.
    func write(_ name: String, rule: [String: Any], prompt: String) throws {
        if failWrites { throw NSError(domain: "fake", code: 1) }
        var stored = rule
        stored["default-prompt"] = ["": prompt]
        stored["version"] = 1
        stored["created"] = 0.0
        rights[name] = stored
    }
}

struct TestError: Error {}

let externalForm = Data(repeating: 7, count: 32)

func object(_ data: Data) -> [String: Any] {
    (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
}

/// Records the verbs the session dispatches; answers from `results`, or throws `error`.
final class FakeEngine: VerbEngine {
    private(set) var calls: [String] = []
    var error: InstallError?
    var statusValue: JSON = .object([("receipt", .string("absent"))])

    func status() -> JSON { calls.append("status"); return statusValue }
    func providerSetup(operatorUID: Int) throws -> JSON { try answer("provider.setup \(operatorUID)") }
    func operatorAdd(callerUID: Int) throws -> JSON { try answer("operator.add \(callerUID)") }
    func serviceStart() throws -> JSON { try answer("service.start") }
    func serviceStop() throws -> JSON { try answer("service.stop") }
    private(set) var requests: [VerbRequest] = []
    private(set) var secrets: [Int32] = []
    func tlsCreate(_ request: TLSCreateRequest) throws -> JSON {
        requests.append(.tlsCreate(request))
        return try answer("tls.create")
    }
    func backendInstall(_ request: BackendInstallRequest) throws -> JSON {
        requests.append(.backendInstall(request))
        return try answer("backend.install")
    }
    func secretStore(_ secret: SecretChannel) throws -> JSON {
        secrets.append(secret.fileDescriptor)
        return try answer("secret.store")
    }
    func companionEnroll(_ request: CompanionEnrollRequest) throws -> JSON {
        requests.append(.companionEnroll(request))
        return try answer("companion.enroll")
    }
    func companionGrantAdmin(fingerprint: String) throws -> JSON {
        requests.append(.companionGrantAdmin(fingerprint: fingerprint))
        return try answer("companion.grant-admin")
    }

    private func answer(_ call: String) throws -> JSON {
        calls.append(call)
        if let error { throw error }
        return .object([("done", .string(call))])
    }
}
