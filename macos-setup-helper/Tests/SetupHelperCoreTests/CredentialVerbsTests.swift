import XCTest
@testable import SetupHelperCore

/// The P4 verbs over a fake installation and a fake provider runner (§11.1).
final class CredentialVerbsTests: XCTestCase {
    private let host = FakeCredentialHost()
    private let runner = FakeProviderRunner()
    private var verbs: CredentialVerbs { CredentialVerbs(host: host, runner: runner) }
    private let state = FakeCredentialHost.account.stateRoot
    private let leaf = String(repeating: "c", count: 64)

    private func refusal(_ body: () throws -> JSON) -> Refusal? {
        do {
            _ = try body()
            return nil
        } catch let error as InstallError {
            return error.refusal
        } catch {
            return .internal
        }
    }

    private func writesTLS(companion: String = "created") -> FakeProviderRunner.Answer {
        FakeProviderRunner.Answer(stdout: #"{"server_ca_der":"MAo=","server_leaf_sha256":"\#(leaf)","companion_ca":"\#(companion)"}"# + "\n") { _ in
            for name in ["provider-cert.pem", "provider-key.pem", "companion-ca.pem"] { self.host.files[name] = Data("pem".utf8) }
        }
    }

    func testTLSCreateRunsTheProviderModeAsTheProviderAndChecksItsFiles() throws {
        runner.answers = [writesTLS()]
        let request = TLSCreateRequest(serverIPs: ["127.0.0.1", "::1"], serverDNS: ["mac.local"], days: 30, replace: false)
        let result = try verbs.tlsCreate(request)
        XCTAssertEqual(result["tls"], .string("created"))
        XCTAssertEqual(result["server_ca_der"], .string("MAo="))
        XCTAssertEqual(result["companion_ca"], .string("created"))
        let run = try XCTUnwrap(runner.invocations.first)
        XCTAssertEqual(run.executable, "/v/vaultwarden-accessd")
        XCTAssertEqual(run.arguments, ["--state-root", state, "--setup-provider-tls", "--tls-days", "30", "--tls-server-ip", "127.0.0.1",
                                       "--tls-server-ip", "::1", "--tls-server-dns", "mac.local"])
        XCTAssertEqual([run.uid, run.gid], [480, 480])
        XCTAssertEqual(run.account, "_vwaccess")
        XCTAssertEqual(run.environment, ProcessToolRunner.environment, "TOOL_ENV only")
        guard case .none = run.input else { return XCTFail("tls.create has no stdin") }
        XCTAssertEqual(host.events, ["verify"], "the binaries are verified before the spawn")
    }

    func testTLSCreateReplaceKeepsTheCompanionCAAndMapsTheProviderExitCodes() throws {
        runner.answers = [writesTLS(companion: "kept")]
        let replace = TLSCreateRequest(serverIPs: ["127.0.0.1"], serverDNS: [], days: 397, replace: true)
        XCTAssertEqual(try verbs.tlsCreate(replace)["tls"], .string("replaced"))
        XCTAssertEqual(runner.invocations.last?.arguments.last, "--tls-replace")
        for (code, expected) in [(2, Refusal.invalidRequest), (3, .exists), (4, .serviceRunning), (5, .credentialsIncomplete),
                                 (1, .internal), (127, .internal)] as [(Int32, Refusal)] {
            runner.answers = [FakeProviderRunner.Answer(code: code)]
            XCTAssertEqual(refusal { try verbs.tlsCreate(replace) }, expected, "exit \(code)")
        }
        runner.answers = [FakeProviderRunner.Answer(stdout: #"{"server_ca_der":"MAo=","server_leaf_sha256":"x","companion_ca":"kept"}"#)]
        XCTAssertEqual(refusal { try verbs.tlsCreate(replace) }, .internal, "an unexpected result")
        runner.answers = [writesTLS()]
        host.fileProblems["provider-key.pem"] = ["state/provider-key.pem mode 0644, expected 0600"]
        XCTAssertEqual(refusal { try verbs.tlsCreate(replace) }, .internal, "a file that differs from the plan")
    }

    func testEveryVerbRefusesARunningServiceAndAnUnverifiedVersionBeforeSpawning() {
        let calls: [() throws -> JSON] = [
            { try self.verbs.tlsCreate(TLSCreateRequest(serverIPs: ["127.0.0.1"], serverDNS: [], days: 1, replace: false)) },
            { try self.verbs.backendInstall(BackendInstallRequest(server: "https://v.test", email: "a@b", clientID: "c",
                                                                  encryptedKey: "2.a|b|c", kdfIterations: 600_000)) },
            { try self.verbs.secretStore(FakeSecret()) },
            { try self.verbs.companionEnroll(CompanionEnrollRequest(csrDER: Data([0x30]), label: "Mac")) },
            { try self.verbs.companionGrantAdmin(fingerprint: self.leaf) },
        ]
        host.loaded = true
        for call in calls { XCTAssertEqual(refusal(call), .serviceRunning) }
        host.loaded = false
        host.verificationError = InstallError("active version 0.7.2 failed verification: x")
        for call in calls { XCTAssertEqual(refusal(call), .internal) }
        XCTAssertTrue(runner.invocations.isEmpty)
    }

    func testBackendInstallSendsTheFieldsOnStdinAndInstallsTheStagedFileOnce() throws {
        let request = BackendInstallRequest(server: "https://vault.example.test", email: "human@example.test", clientID: "user.0000",
                                            encryptedKey: "2.aXY=|ZGF0YQ==|bWFj", kdfIterations: 600_000)
        let writes = FakeProviderRunner.Answer { _ in self.host.files[CredentialVerbs.backendStaging] = Data("backend".utf8) }
        runner.answers = [writes]
        XCTAssertEqual(try verbs.backendInstall(request), .object([("backend", .string("installed"))]))
        let run = try XCTUnwrap(runner.invocations.first)
        XCTAssertEqual(run.executable, "/v/vw-access")
        XCTAssertEqual(run.arguments, ["setup", "backend-json", "--out", "\(state)/.backend.json.staged", "--cli-config", "/dev/stdin",
                                       "--kdf", "pbkdf2", "--kdf-iterations", "600000"])
        XCTAssertFalse(run.arguments.contains { $0.contains("example.test") || $0.contains("2.aXY") }, "fields never in argv")
        guard case .bytes(let stdin) = run.input else { return XCTFail("fields go on stdin") }
        XCTAssertEqual(try JSONReader.parse(stdin), request.cliConfig)
        XCTAssertEqual(host.files["backend.json"], Data("backend".utf8))
        XCTAssertEqual(host.events, ["verify", "remove .backend.json.staged", "install .backend.json.staged backend.json"])
        runner.answers = [writes]
        XCTAssertEqual(try verbs.backendInstall(request)["backend"], .string("unchanged"), "the same fields again")
        runner.answers = [FakeProviderRunner.Answer { _ in self.host.files[CredentialVerbs.backendStaging] = Data("other".utf8) }]
        XCTAssertEqual(refusal { try verbs.backendInstall(request) }, .exists, "never replaced")
        XCTAssertEqual(host.files["backend.json"], Data("backend".utf8))
        XCTAssertNil(host.files[CredentialVerbs.backendStaging], "the staged file is removed")
        runner.answers = [FakeProviderRunner.Answer(code: 1)]
        XCTAssertEqual(refusal { try verbs.backendInstall(request) }, .invalidRequest)
    }

    func testSecretStoreHandsTheDescriptorOverAndChecksTheRecord() throws {
        let secret = FakeSecret()
        secret.fileDescriptor = 9
        XCTAssertEqual(try verbs.secretStore(secret)["secret"], .string("stored"))
        let run = try XCTUnwrap(runner.invocations.first)
        XCTAssertEqual(run.arguments, ["--state-root", state, "--store-bootstrap-secret"])
        guard case .descriptor(9) = run.input else { return XCTFail("the descriptor is the child's stdin") }
        XCTAssertEqual(secret.closed, 0, "the session closes it, after the call")
        host.secretIssues = ["state/secrets is missing"]
        XCTAssertEqual(refusal { try verbs.secretStore(secret) }, .internal)
        host.secretIssues = []
        runner.answers = [FakeProviderRunner.Answer(code: 1)]
        XCTAssertEqual(refusal { try verbs.secretStore(secret) }, .internal)
    }

    func testCompanionEnrollSendsTheRequestOnStdinAndChecksTheFingerprint() throws {
        let certificate = Data([0x30, 0x03, 0x02, 0x01, 0x01])
        let issued = #"{"certificate_der":"\#(certificate.base64EncodedString())","fingerprint_sha256":"\#(sha256(certificate))"}"#
        runner.answers = [FakeProviderRunner.Answer(stdout: issued)]
        let csr = Data([0x30, 0x0a, 0x01])
        let result = try verbs.companionEnroll(CompanionEnrollRequest(csrDER: csr, label: "Sixto's Mac"))
        XCTAssertEqual(result["fingerprint_sha256"], .string(sha256(certificate)))
        XCTAssertEqual(result["administrator"], .bool(false))
        let run = try XCTUnwrap(runner.invocations.first)
        XCTAssertEqual(run.arguments, ["--state-root", state, "--companion-issue-and-enroll", "--companion-label", "Sixto's Mac"])
        guard case .bytes(csr) = run.input else { return XCTFail("the request goes on stdin") }
        runner.answers = [FakeProviderRunner.Answer(stdout: issued.replacingOccurrences(of: sha256(certificate), with: leaf))]
        XCTAssertEqual(refusal { try verbs.companionEnroll(CompanionEnrollRequest(csrDER: csr, label: "M")) }, .internal)
        runner.answers = [FakeProviderRunner.Answer(code: 5)]
        XCTAssertEqual(refusal { try verbs.companionEnroll(CompanionEnrollRequest(csrDER: csr, label: "M")) }, .credentialsIncomplete)
        runner.answers = [FakeProviderRunner.Answer(code: 2)]
        XCTAssertEqual(refusal { try verbs.companionEnroll(CompanionEnrollRequest(csrDER: csr, label: "M")) }, .invalidRequest)
    }

    func testGrantAdminNeedsAnEnrolledCompanion() throws {
        let other = String(repeating: "d", count: 64)
        runner.answers = [FakeProviderRunner.Answer(stdout: #"[{"fingerprint":"\#(other)","label":"Mac"}]"#)]
        XCTAssertEqual(refusal { try verbs.companionGrantAdmin(fingerprint: leaf) }, .invalidRequest)
        XCTAssertEqual(runner.invocations.map(\.arguments), [["--state-root", state, "--companion-list"]])
        runner.answers = [FakeProviderRunner.Answer(stdout: #"[{"fingerprint":"\#(leaf)","label":"Mac"}]"#), FakeProviderRunner.Answer()]
        XCTAssertEqual(try verbs.companionGrantAdmin(fingerprint: leaf)["administrator"], .bool(true))
        XCTAssertEqual(runner.invocations.last?.arguments, ["--state-root", state, "--companion-grant-admin", leaf])
        runner.answers = [FakeProviderRunner.Answer(stdout: #"[{"fingerprint":"\#(leaf)","label":"Mac"}]"#), FakeProviderRunner.Answer(code: 1)]
        XCTAssertEqual(refusal { try verbs.companionGrantAdmin(fingerprint: leaf) }, .internal)
    }

    func testRefusalMessagesNameTheProgramAndExitCodeOnly() {
        let canary = "CANARY-5b1e"
        runner.answers = [FakeProviderRunner.Answer(code: 2, stdout: canary)]
        do {
            _ = try verbs.companionEnroll(CompanionEnrollRequest(csrDER: Data(canary.utf8), label: canary))
            XCTFail("refused")
        } catch {
            XCTAssertEqual("\(error)", "vaultwarden-accessd --companion-issue-and-enroll exited 2")
        }
    }
}
