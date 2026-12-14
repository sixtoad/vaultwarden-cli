import XCTest
@testable import SetupHelperCore

final class SessionTests: XCTestCase {
    private var authorizer = FakeAuthorizer()
    private var log = FakeLog()
    private var verifier = FakeVerifier()
    private var engine = FakeEngine()

    private func session(rightsIntact: Bool = true, probe: SystemProbe = FakeProbe()) -> ConnectionSession {
        HelperService(helperVersion: "0.7.0", rightsIntact: rightsIntact, authorizer: authorizer, probe: probe, log: log,
                      engine: engine)
            .session(verifier: verifier)
    }

    private func call(_ session: ConnectionSession, _ verb: String, _ request: String = "{}", form: Data = externalForm,
                      secret: SecretChannel? = nil) -> Reply {
        session.call(verb: verb, request: Data(request.utf8), authorization: form, secret: secret)
    }

    func testHelloAnswersTheCompanionWithVersionsAndTheFloor() {
        verifier.result = .success(companionFacts(version: "0.0.1", console: false))
        XCTAssertEqual(try session().hello().get(),
                       Hello(helperVersion: "0.7.0", protocolVersion: 1, minCompanionVersion: "0.1.0"))
        verifier.result = .success(companionFacts(identifier: "dev.vaultwarden.other"))
        XCTAssertThrowsError(try session().hello().get())
        XCTAssertEqual(log.entries.map(\.result), ["ok", "caller_refused"])
    }

    func testStatusNeedsNoAuthorizationAndReportsTheReceiptOperator() {
        let receipt = #"{"schema": 2, "status": "installed", "active_version": "0.7.0", "previous_version": null, "inputs": {"operator_uid": "501"}}"#
        let reply = call(session(rightsIntact: false, probe: FakeProbe(result: .success(Data(receipt.utf8)))), "status", form: Data())
        XCTAssertNil(reply.refusal)
        let body = object(reply.body)
        XCTAssertEqual(body["operator_is_caller"] as? Bool, true)
        XCTAssertEqual(body["active_version"] as? String, "0.7.0")
        XCTAssertEqual(body["receipt_schema"] as? Int, 2)
        XCTAssertEqual(body["helper_version"] as? String, "0.7.0")
        XCTAssertEqual(body["implemented_verbs"] as? [String],
                       ["operator.add", "provider.setup", "service.start", "service.stop", "status"])
        XCTAssertTrue(authorizer.asked.isEmpty)
    }

    func testStatusRequestMustBeExactlyAnEmptyObject() {
        let session = session()
        for request in [#"{"x": 1}"#, "[]", "null", "", "{", #"{"a":""#, String(repeating: " ", count: 16 * 1024) + "{}"] {
            XCTAssertEqual(call(session, "status", request).refusal, .invalidRequest, request)
        }
        XCTAssertNil(call(session, "status", String(repeating: " ", count: 16 * 1024 - 2) + "{}").refusal)
    }

    func testUnknownVerbsAreRefusedWithoutPrompting() {
        for verb in ["", "STATUS", "status ", "provider.remove", "uninstall", "hello"] {
            XCTAssertEqual(call(session(), verb).refusal, .invalidRequest, verb)
        }
        XCTAssertTrue(authorizer.asked.isEmpty)
        XCTAssertEqual(Set(log.entries.map(\.operation)), ["unknown"], "a caller's string is never logged")
    }

    /// The request each verb accepts (§7); P4 verbs only need a JSON object until they land.
    static let validRequests: [Verb: String] = [
        .providerSetup: #"{"agent_account": false}"#, .serviceStop: #"{"acknowledge_active_work": true}"#]

    func testEveryGuardedVerbIsAuthorizedWithItsRightThenRunOrRefusedNotImplemented() {
        for verb in Verb.allCases where verb != .status {
            let secret: SecretChannel? = verb.takesSecret ? FakeSecret() : nil
            let reply = call(session(), verb.rawValue, Self.validRequests[verb] ?? "{}", secret: secret)
            XCTAssertEqual(reply.refusal, Verb.implemented.contains(verb) ? nil : .notImplemented, verb.rawValue)
        }
        XCTAssertEqual(authorizer.asked.map(\.0), Verb.allCases.compactMap(\.right))
        XCTAssertEqual(engine.calls, ["provider.setup 501", "operator.add 501", "service.start", "service.stop"],
                       "the operator is the audit token's UID, never a request field")
        authorizer.outcome = .canceled
        XCTAssertEqual(call(session(), "service.start").refusal, .canceled)
        XCTAssertEqual(call(session(rightsIntact: false), "service.start").refusal, .rightsTampered)
        XCTAssertEqual(engine.calls.count, 4, "a refused authorization runs nothing")
    }

    func testP3RequestsAreExact() {
        let session = session()
        let refused: [(String, String)] = [
            ("provider.setup", "{}"), ("provider.setup", #"{"agent_account": true}"#),
            ("provider.setup", #"{"agent_account": 0}"#), ("provider.setup", #"{"agent_account": false, "x": 1}"#),
            ("provider.setup", #"{"agent_account": "false"}"#),
            ("operator.add", #"{"uid": 0}"#), ("service.start", #"{"x": null}"#),
            ("service.stop", "{}"), ("service.stop", #"{"acknowledge_active_work": false}"#),
            ("service.stop", #"{"acknowledge_active_work": 1}"#), ("service.stop", "[true]")]
        for (verb, request) in refused {
            XCTAssertEqual(call(session, verb, request).refusal, .invalidRequest, "\(verb) \(request)")
        }
        XCTAssertTrue(engine.calls.isEmpty)
        XCTAssertTrue(authorizer.asked.isEmpty, "a malformed request never prompts")
    }

    func testInstallerRefusalsCarryTheirClassAndLogTheMessageOnly() {
        engine.error = InstallError("the installation's operator is UID 502", refusal: .operatorMismatch)
        let reply = call(session(), "operator.add")
        XCTAssertEqual(reply.refusal, .operatorMismatch)
        XCTAssertEqual(reply.body, Data("{}".utf8), "the reply carries only the class")
        XCTAssertFalse(reply.invalidate)
        XCTAssertEqual(log.entries.last?.detail, "the installation's operator is UID 502")
        engine.error = InstallError("version 0.7.0 is installed; use upgrade", refusal: .exists)
        XCTAssertEqual(call(session(), "provider.setup", #"{"agent_account": false}"#).refusal, .exists)
        engine.error = InstallError("something else")
        XCTAssertEqual(call(session(), "service.start").refusal, .internal)
    }

    func testStatusIncludesTheInstallationReport() {
        engine.statusValue = .object([("receipt", .string("present")), ("problems", .strings(["x"]))])
        let body = object(call(session(), "status").body)
        let installation = body["installation"] as? [String: Any]
        XCTAssertEqual(installation?["problems"] as? [String], ["x"])
        XCTAssertEqual(body["implemented_verbs"] as? [String],
                       ["operator.add", "provider.setup", "service.start", "service.stop", "status"])
    }

    func testARefusedCallerIsInvalidatedAndNothingElseRuns() {
        for facts in [companionFacts(team: "ABCDEFGHIJ"), companionFacts(console: false)] {
            verifier.result = .success(facts)
            let secret = FakeSecret()
            let reply = call(session(), "service.start", secret: secret)
            XCTAssertEqual(reply.refusal, .callerRefused)
            XCTAssertTrue(reply.invalidate)
            XCTAssertEqual(secret.closed, 1)
        }
        verifier.result = .success(companionFacts(version: "0.0.1"))
        let tooOld = call(session(), "status")
        XCTAssertEqual(tooOld.refusal, .companionTooOld)
        XCTAssertFalse(tooOld.invalidate)
        XCTAssertTrue(authorizer.asked.isEmpty)
        XCTAssertEqual(log.entries.compactMap(\.callerUID), [], "a refused caller's UID is not attributed")
    }

    func testTheSecretIsOnlyEverClosedAndRefusedWhereTheVerbTakesNone() {
        let secret = FakeSecret()
        XCTAssertEqual(call(session(), "status", secret: secret).refusal, .invalidRequest)
        XCTAssertEqual(secret.closed, 1)
        let stored = FakeSecret()
        XCTAssertEqual(call(session(), "secret.store", secret: stored).refusal, .notImplemented)
        XCTAssertEqual(stored.closed, 1)
    }

    func testLogsCarryNoRequestContent() {
        let canary = "CANARY-7f3a9c"
        _ = call(session(), "status", #"{"k": "\#(canary)"}"#)
        _ = call(session(), "provider.setup", #"{"agent_account": "\#(canary)"}"#)
        _ = call(session(), canary)
        XCTAssertEqual(log.entries.count, 3)
        XCTAssertFalse(String(describing: log.entries).contains(canary))
        XCTAssertEqual(log.entries.map(\.callerUID), [501, 501, 501])
        XCTAssertEqual(log.entries.map(\.result), ["invalid_request", "invalid_request", "invalid_request"])
    }

    func testASecondCallWhileOneRunsIsBusy() {
        let session = session()
        authorizer.gate = DispatchSemaphore(value: 0)
        authorizer.entered = DispatchSemaphore(value: 0)
        let finished = expectation(description: "first call")
        DispatchQueue.global().async {
            XCTAssertNil(self.call(session, "service.start").refusal)
            finished.fulfill()
        }
        XCTAssertEqual(authorizer.entered?.wait(timeout: .now() + 5), .success)
        XCTAssertEqual(call(session, "status").refusal, .busy)
        authorizer.gate?.signal()
        wait(for: [finished], timeout: 5)
        authorizer.gate = nil
        XCTAssertNil(call(session, "status").refusal, "the session is free again")
        XCTAssertNil(call(self.session(), "status").refusal)
    }
}
