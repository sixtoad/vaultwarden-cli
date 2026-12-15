import XCTest
@testable import SetupHelperCore

/// The P4 verbs' CLI flags (§9): the same requests and rules as XPC.
final class CLICredentialTests: XCTestCase {
    private var engine = FakeEngine()
    private var err: [String] = []
    private let secret = FakeSecret()

    private func run(_ arguments: [String], sudo: String? = "501") -> Int32 {
        CLI.run(arguments, CLI.Context(effectiveUID: 0, realUID: 0, sudoUID: sudo, engine: engine, stdout: { _ in },
                                       stderr: { self.err.append($0) }, secretInput: secret))
    }

    func testFlagsBuildTheXPCRequests() {
        XCTAssertEqual(run(["tls.create"]), 0)
        XCTAssertEqual(run(["tls.create", "--server-ip", "127.0.0.1", "--server-ip", "::1", "--server-dns", "mac.local", "--days", "30",
                            "--replace"]), 0)
        XCTAssertEqual(run(["backend.install", "--server", "https://vault.example.test", "--email", "h@example.test", "--client-id", "user.1",
                            "--encrypted-key", "2.a|b|c", "--kdf", "pbkdf2", "--kdf-iterations", "600000"]), 0)
        let fingerprint = String(repeating: "e", count: 64)
        XCTAssertEqual(run(["companion.enroll", "--csr-base64", "MAo=", "--label", "Mac"]), 0)
        XCTAssertEqual(run(["companion.grant-admin", "--fingerprint", fingerprint]), 0)
        XCTAssertEqual(run(["secret.store"]), 0)
        XCTAssertEqual(engine.requests, [
            .tlsCreate(TLSCreateRequest(serverIPs: ["127.0.0.1"], serverDNS: [], days: 397, replace: false)),
            .tlsCreate(TLSCreateRequest(serverIPs: ["127.0.0.1", "::1"], serverDNS: ["mac.local"], days: 30, replace: true)),
            .backendInstall(BackendInstallRequest(server: "https://vault.example.test", email: "h@example.test", clientID: "user.1",
                                                  encryptedKey: "2.a|b|c", kdfIterations: 600_000)),
            .companionEnroll(CompanionEnrollRequest(csrDER: Data([0x30, 0x0a]), label: "Mac")),
            .companionGrantAdmin(fingerprint: fingerprint),
        ])
        XCTAssertEqual(engine.secrets, [42], "secret.store hands over the CLI's stdin")
        XCTAssertTrue(err.isEmpty)
    }

    func testFlagsTheXPCRulesRefuseAreUsageErrors() {
        let refused: [[String]] = [
            ["tls.create", "--server-ip", "10.0.0.1"], ["tls.create", "--days", "x"], ["tls.create", "--days"],
            ["tls.create", "--replace", "--replace"], ["tls.create", "--key", "k"],
            ["backend.install", "--server", "https://v.test"],
            ["backend.install", "--server", "https://v.test", "--email", "a@b", "--client-id", "c", "--encrypted-key", "2.a|b|c",
             "--kdf", "argon2id", "--kdf-iterations", "3"],
            ["secret.store", "--secret", "s"], ["secret.store", "s"],
            ["companion.enroll", "--label", "Mac"], ["companion.enroll", "--csr-base64", "MAo=", "--label", " Mac"],
            ["companion.grant-admin", "--fingerprint", "ABC"],
        ]
        for arguments in refused { XCTAssertEqual(run(arguments), CLI.exitUsage, "\(arguments)") }
        XCTAssertTrue(engine.calls.isEmpty)
        XCTAssertFalse(err.joined().contains("argon2id"), "a usage error names the flag, not the value")
    }

    func testP4VerbsNeedSudoLikeTheOthers() {
        XCTAssertEqual(run(["secret.store"], sudo: nil), CLI.exitRefused)
        XCTAssertEqual(err.last?.hasPrefix("vw-setup-helper: operator_mismatch: "), true)
        engine.error = InstallError("tls.create changes provider state: stop the provider first (service.stop)", refusal: .serviceRunning)
        XCTAssertEqual(run(["tls.create"]), CLI.exitRefused)
        XCTAssertEqual(err.last, "vw-setup-helper: service_running: tls.create changes provider state: stop the provider first (service.stop)")
    }
}
