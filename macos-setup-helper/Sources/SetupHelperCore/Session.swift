import Foundation

/// The installer verbs the session dispatches to (P3, §7); `SetupEngine` in the helper.
public protocol VerbEngine {
    func status() -> JSON
    func providerSetup(operatorUID: Int) throws -> JSON
    func operatorAdd(callerUID: Int) throws -> JSON
    func serviceStart() throws -> JSON
    func serviceStop() throws -> JSON
}

extension SetupEngine: VerbEngine {}

/// The read end of the companion's pipe (§7). The helper never reads it: the only
/// operation is closing it (P4 hands it to a child as stdin instead).
public protocol SecretChannel: AnyObject {
    func close()
}

/// One structured log record (§7.4). It has no field for request content, so
/// nothing a caller sends can reach the log.
public struct LogEntry: Equatable, Sendable {
    public let operation: String
    public let callerUID: UInt32?
    public let cdhashDigest: String?
    public let result: String
    public let milliseconds: Int
    /// The installer's own refusal message (account names, paths, versions), never
    /// request content: P3 verbs take only fixed booleans.
    public var detail: String? = nil
}

public protocol HelperLog {
    func record(_ entry: LogEntry)
}

public struct Hello: Equatable, Sendable {
    public let helperVersion: String
    public let protocolVersion: Int
    public let minCompanionVersion: String
}

public struct Reply: Equatable {
    public let body: Data
    public let refusal: Refusal?
    /// Set on a caller refusal: the adapter invalidates the connection after replying.
    public let invalidate: Bool

    static func refused(_ refusal: Refusal, invalidate: Bool = false) -> Reply {
        Reply(body: Data("{}".utf8), refusal: refusal, invalidate: invalidate)
    }
}

/// Process-wide state: what the helper found at start, and its collaborators.
public final class HelperService {
    let helperVersion: String
    let rightsIntact: Bool
    let authorizer: Authorizer
    let probe: SystemProbe
    let log: HelperLog
    let engine: VerbEngine

    public init(helperVersion: String, rightsIntact: Bool, authorizer: Authorizer, probe: SystemProbe, log: HelperLog,
                engine: VerbEngine) {
        self.helperVersion = helperVersion
        self.rightsIntact = rightsIntact
        self.authorizer = authorizer
        self.probe = probe
        self.log = log
        self.engine = engine
    }

    /// One per XPC connection; `verifier` reads the facts of the message being handled.
    public func session(verifier: CallerVerifier) -> ConnectionSession {
        ConnectionSession(service: self, verifier: verifier)
    }
}

/// Handles the messages of one connection. At most one `call` runs at a time.
public final class ConnectionSession {
    private let service: HelperService
    private let verifier: CallerVerifier
    private let lock = NSLock()
    private var inFlight = false

    init(service: HelperService, verifier: CallerVerifier) {
        self.service = service
        self.verifier = verifier
    }

    /// Answers any peer whose signature, team and identifier pass; the version floor
    /// is in the reply so an older companion can say "update the companion".
    public func hello() -> Result<Hello, Refusal> {
        let start = DispatchTime.now()
        guard let facts = try? verifier.facts(), facts.satisfiesRequirement,
              facts.teamID == CallerRequirement.teamID,
              facts.identifier == CallerRequirement.companionIdentifier else {
            record("hello", nil, .callerRefused, start)
            return .failure(.callerRefused)
        }
        record("hello", Caller(uid: facts.effectiveUID, version: facts.shortVersion ?? "", cdhashDigest: facts.cdhashDigest), nil, start)
        return .success(Hello(helperVersion: service.helperVersion, protocolVersion: HelperProtocol.version,
                              minCompanionVersion: CallerRequirement.minimumCompanionVersion))
    }

    public func call(verb name: String, request: Data, authorization: Data, secret: SecretChannel?) -> Reply {
        defer { secret?.close() }
        let start = DispatchTime.now()
        guard begin() else {
            record(Verb(rawValue: name)?.rawValue ?? "unknown", nil, .busy, start)
            return .refused(.busy)
        }
        defer { end() }
        let caller: Caller
        switch CallerPolicy.evaluate(verifier) {
        case .failure(let refusal):
            record(Verb(rawValue: name)?.rawValue ?? "unknown", nil, refusal, start)
            return .refused(refusal, invalidate: refusal == .callerRefused)
        case .success(let verified):
            caller = verified
        }
        var detail: String?
        let reply = dispatch(name, request, authorization, secret != nil, caller, &detail)
        record(Verb(rawValue: name)?.rawValue ?? "unknown", caller, reply.refusal, start, detail: detail)
        return reply
    }

    private func dispatch(_ name: String, _ request: Data, _ authorization: Data, _ hasSecret: Bool, _ caller: Caller,
                          _ detail: inout String?) -> Reply {
        guard let verb = Verb(rawValue: name) else { return .refused(.invalidRequest) }
        if hasSecret && !verb.takesSecret { return .refused(.invalidRequest) }
        if let refusal = RequestDecoder.validate(verb, request) { return .refused(refusal) }
        if let refusal = AuthorizationPolicy.check(verb, externalForm: authorization, rightsIntact: service.rightsIntact,
                                                   authorizer: service.authorizer) {
            return .refused(refusal)
        }
        guard Verb.implemented.contains(verb) else { return .refused(.notImplemented) }
        let engine = service.engine, uid = Int(caller.uid)
        let run: () throws -> JSON
        switch verb {
        case .status:
            var report = StatusReport.make(caller: caller, helperVersion: service.helperVersion, probe: service.probe)
            report["installation"] = engine.status().foundation
            return Reply(body: ReplyEncoder.encode(report), refusal: nil, invalidate: false)
        case .providerSetup: run = { try engine.providerSetup(operatorUID: uid) }
        case .operatorAdd: run = { try engine.operatorAdd(callerUID: uid) }
        case .serviceStart: run = { try engine.serviceStart() }
        case .serviceStop: run = { try engine.serviceStop() }
        default: return .refused(.notImplemented)
        }
        do {
            return Reply(body: ReplyEncoder.encode(try run()), refusal: nil, invalidate: false)
        } catch let error as InstallError {
            detail = error.message
            return .refused(error.refusal)
        } catch {
            detail = "\(error)"
            return .refused(.internal)
        }
    }

    private func begin() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if inFlight { return false }
        inFlight = true
        return true
    }

    private func end() {
        lock.lock()
        inFlight = false
        lock.unlock()
    }

    private func record(_ operation: String, _ caller: Caller?, _ refusal: Refusal?, _ start: DispatchTime, detail: String? = nil) {
        let elapsed = DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds
        service.log.record(LogEntry(operation: operation, callerUID: caller?.uid, cdhashDigest: caller?.cdhashDigest,
                                    result: refusal?.rawValue ?? "ok", milliseconds: Int(elapsed / 1_000_000), detail: detail))
    }
}
