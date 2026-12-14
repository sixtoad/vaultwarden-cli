import XCTest
@testable import SetupHelperCore

final class CLITests: XCTestCase {
    private var engine = FakeEngine()
    private var out: [String] = [], err: [String] = []

    private func run(_ arguments: [String], euid: UInt32 = 0, uid: UInt32 = 0, sudo: String? = "501") -> Int32 {
        CLI.run(arguments, CLI.Context(effectiveUID: euid, realUID: uid, sudoUID: sudo, engine: engine,
                                       stdout: { self.out.append($0) }, stderr: { self.err.append($0) }))
    }

    func testEachVerbRunsUnderSudoWithTheSudoUIDAsTheOperator() {
        XCTAssertEqual(run(["provider.setup"]), 0)
        XCTAssertEqual(run(["operator.add"]), 0)
        XCTAssertEqual(run(["service.start"]), 0)
        XCTAssertEqual(run(["service.stop", "--acknowledge-active-work"]), 0)
        XCTAssertEqual(engine.calls, ["provider.setup 501", "operator.add 501", "service.start", "service.stop"])
        XCTAssertEqual(out.first, #"{\#n  "done": "provider.setup 501"\#n}"#)
    }

    func testRootIsRequiredAndTheOperatorMustBeTheSudoCaller() {
        XCTAssertEqual(run(["provider.setup"], euid: 501, uid: 501), CLI.exitRefused)
        XCTAssertEqual(run(["provider.setup"], euid: 0, uid: 501), CLI.exitRefused, "a setuid-style euid alone is not sudo")
        XCTAssertTrue(err.allSatisfy { $0.hasPrefix("vw-setup-helper: denied: ") })
        err = []
        for sudo in [nil, "", "0", "abc", "-5", "501 "] as [String?] {
            XCTAssertEqual(run(["operator.add"], sudo: sudo), CLI.exitRefused, String(describing: sudo))
        }
        XCTAssertEqual(err.count, 6)
        XCTAssertTrue(err.allSatisfy { $0.hasPrefix("vw-setup-helper: operator_mismatch: ") })
        XCTAssertTrue(engine.calls.isEmpty)
    }

    func testStopNeedsTheAcknowledgementAndOtherVerbsTakeNoOptions() {
        XCTAssertEqual(run(["service.stop"]), CLI.exitUsage)
        XCTAssertTrue(err.last?.contains("--acknowledge-active-work") ?? false)
        XCTAssertEqual(run(["provider.setup", "--agent-account"]), CLI.exitUsage)
        XCTAssertEqual(run(["status", "-v"]), CLI.exitUsage)
        XCTAssertEqual(run(["nonsense"]), CLI.exitUsage)
        XCTAssertEqual(run([]), CLI.exitUsage)
        XCTAssertTrue(engine.calls.isEmpty)
    }

    func testStatusNeedsNoRootAndExitsNonZeroUntilInstalledWithoutProblems() {
        XCTAssertEqual(run(["status"], euid: 501, uid: 501, sudo: nil), 1)
        engine.statusValue = .object([("receipt", .string("present")), ("receipt_status", .string("installed")),
                                      ("problems", .strings([]))])
        XCTAssertEqual(run(["status"], euid: 501, uid: 501, sudo: nil), 0)
        engine.statusValue = .object([("receipt", .string("present")), ("receipt_status", .string("installed")),
                                      ("problems", .strings(["x"]))])
        XCTAssertEqual(run(["status"]), 1)
    }

    func testLaterVerbsAreNotImplementedAndRefusalsPrintTheirClassAndMessage() {
        XCTAssertEqual(run(["tls.create"]), CLI.exitRefused)
        XCTAssertEqual(err.last, "vw-setup-helper: not_implemented: tls.create arrives with a later helper")
        engine.error = InstallError("credentials incomplete: x is missing", refusal: .credentialsIncomplete)
        XCTAssertEqual(run(["service.start"]), CLI.exitRefused)
        XCTAssertEqual(err.last, "vw-setup-helper: credentials_incomplete: credentials incomplete: x is missing")
    }
}
