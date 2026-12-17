import XCTest
@testable import SetupHelperCore

/// P6: `uninstall` and `rollback` are CLI-only root commands (§3.4, §3.5). Their
/// installer behaviour is proven against Python by the parity script; these tests
/// cover the CLI rules, the missing receipt and the setup helper's own removal.
final class MaintenanceTests: XCTestCase {
    private var maintenance = FakeMaintenance()
    private var out: [String] = [], err: [String] = []

    private func run(_ arguments: [String], euid: UInt32 = 0, uid: UInt32 = 0, sudo: String? = nil,
                     engine: MaintenanceEngine? = nil) -> Int32 {
        CLI.run(arguments, CLI.Context(effectiveUID: euid, realUID: uid, sudoUID: sudo, engine: FakeEngine(),
                                       stdout: { self.out.append($0) }, stderr: { self.err.append($0) },
                                       maintenance: engine ?? maintenance))
    }

    func testTheCommandsAreNotVerbsAndNeedNoRight() {
        XCTAssertNil(Verb(rawValue: "uninstall"))
        XCTAssertNil(Verb(rawValue: "rollback"))
        XCTAssertTrue(CLI.recognizes(["uninstall"]))
        XCTAssertTrue(CLI.recognizes(["rollback"]))
        XCTAssertFalse(CLI.recognizes(["uninstall.all"]))
        XCTAssertTrue(CLI.usage.contains("uninstall [--purge [--remove-accounts]] --acknowledge-active-work"))
        XCTAssertTrue(CLI.usage.contains("rollback [--to-version X] --confirm-state-compatible --acknowledge-active-work"))
    }

    func testFlagsParseAsThePythonInstallersParser() {
        XCTAssertEqual(try MaintenanceRequest.parse(.uninstall, []).get(), .uninstall(UninstallRequest()))
        XCTAssertEqual(try MaintenanceRequest.parse(.uninstall, ["--acknowledge-active-work", "--remove-accounts", "--purge"]).get(),
                       .uninstall(UninstallRequest(purge: true, removeAccounts: true, acknowledged: true)))
        XCTAssertEqual(try MaintenanceRequest.parse(.rollback, ["--to-version", "0.7.3", "--confirm-state-compatible"]).get(),
                       .rollback(RollbackRequest(toVersion: "0.7.3", confirmStateCompatible: true)))
        XCTAssertEqual(try MaintenanceRequest.parse(.rollback, []).get(), .rollback(RollbackRequest()))
    }

    func testArgumentErrorsAreUsageAndReachNoEngine() {
        let cases: [[String]] = [
            ["uninstall", "--purge", "--purge"], ["uninstall", "--to-version", "0.7.3"], ["uninstall", "--dry-run"],
            ["uninstall", "purge"], ["rollback", "--to-version"], ["rollback", "--to-version", ""],
            ["rollback", "--to-version", "--acknowledge-active-work"], ["rollback", "--purge"],
            ["rollback", "--to-version", "0.7.3", "--to-version", "0.7.2"]]
        for arguments in cases {
            XCTAssertEqual(run(arguments), CLI.exitUsage, "\(arguments)")
        }
        XCTAssertEqual(err.count, cases.count)
        XCTAssertTrue(err.allSatisfy { $0.hasPrefix("vw-setup-helper: uninstall: ") || $0.hasPrefix("vw-setup-helper: rollback: ") }, "\(err)")
        XCTAssertTrue(maintenance.calls.isEmpty)
    }

    func testRootIsRequiredButNoOperator() {
        XCTAssertEqual(run(["uninstall", "--acknowledge-active-work"], euid: 501, uid: 501), CLI.exitRefused)
        XCTAssertEqual(run(["rollback", "--confirm-state-compatible"], euid: 0, uid: 501), CLI.exitRefused, "euid alone is not sudo")
        XCTAssertEqual(err, ["vw-setup-helper: denied: uninstall must run as root: sudo /Library/VaultwardenAccess/libexec/current/vw-setup-helper uninstall",
                             "vw-setup-helper: denied: rollback must run as root: sudo /Library/VaultwardenAccess/libexec/current/vw-setup-helper rollback"])
        XCTAssertTrue(maintenance.calls.isEmpty)
        XCTAssertEqual(run(["uninstall", "--purge", "--acknowledge-active-work"], sudo: nil), 0, "a root shell needs no SUDO_UID")
        XCTAssertEqual(run(["rollback", "--to-version", "0.7.3"], sudo: "501"), 0)
        XCTAssertEqual(maintenance.calls, ["uninstall purge=true accounts=false ack=true helper=true", "rollback to=0.7.3 confirm=false ack=false"])
        XCTAssertEqual(out, [#"{\#n  "provider": "uninstalled"\#n}"#, #"{\#n  "rollback": "switched"\#n}"#])
    }

    func testIncompleteRemovalExitsThreeAndRefusalsPrintTheirClass() {
        maintenance.complete = false
        XCTAssertEqual(run(["uninstall", "--acknowledge-active-work"]), CLI.exitIncomplete)
        maintenance.error = InstallError("no installation recorded by this installer", refusal: .notInstalled)
        XCTAssertEqual(run(["rollback"]), CLI.exitRefused)
        XCTAssertEqual(err.last, "vw-setup-helper: not_installed: no installation recorded by this installer")
    }

    func testWithoutAMaintenanceEngineTheCommandsAreRefused() {
        let code = CLI.run(["uninstall"], CLI.Context(effectiveUID: 0, realUID: 0, sudoUID: nil, engine: FakeEngine(),
                                                      stdout: { _ in }, stderr: { self.err.append($0) }))
        XCTAssertEqual(code, CLI.exitRefused)
        XCTAssertEqual(err, ["vw-setup-helper: internal: uninstall is not available"])
    }

    // ---- the real engine on a temporary root --------------------------------------------
    private func temporaryRoot() throws -> String {
        let root = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                               appropriateFor: URL(fileURLWithPath: NSTemporaryDirectory()), create: true)
            .resolvingSymlinksInPath().path
        addTeardownBlock { try? FileManager.default.removeItem(atPath: root) }
        try FileManager.default.createDirectory(atPath: "\(root)/Library/LaunchDaemons", withIntermediateDirectories: true)
        return root
    }

    func testMissingReceiptRefusesNotInstalledBeforeAnyToolRuns() throws {
        let root = try temporaryRoot()
        let tools = RecordingTools()
        let installer = Installer(root: root, tools: tools, out: { _ in })
        XCTAssertThrowsError(try installer.uninstall(purge: true, removeAccounts: true, acknowledged: true)) {
            XCTAssertEqual($0 as? InstallError, InstallError("no installation recorded by this installer", refusal: .notInstalled))
        }
        XCTAssertThrowsError(try installer.rollback(toVersion: nil, confirmStateCompatible: true, acknowledged: true)) {
            XCTAssertEqual(($0 as? InstallError)?.refusal, .notInstalled)
        }
        XCTAssertThrowsError(try installer.uninstall(purge: false, removeAccounts: true, acknowledged: true), "--remove-accounts needs --purge") {
            XCTAssertEqual(($0 as? InstallError)?.refusal, .invalidRequest)
        }
        XCTAssertTrue(tools.calls.isEmpty)
        let engine = SetupEngine(InstallEnvironment(root: root, tools: tools, version: "0.7.4"))
        XCTAssertEqual(run(["rollback", "--confirm-state-compatible", "--acknowledge-active-work"], engine: engine), CLI.exitRefused)
        XCTAssertEqual(err.last, "vw-setup-helper: not_installed: no installation recorded by this installer")
        XCTAssertTrue(tools.calls.isEmpty)
    }

    func testWithTombstonesOnlyNothingIsInstalled() throws {
        let root = try temporaryRoot()
        try FileManager.default.createDirectory(atPath: "\(root)/Library/VaultwardenAccess", withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: "\(root)\(Layout.tombstones)", contents: Data("{}".utf8))
        let installer = Installer(root: root, tools: RecordingTools(), out: { _ in })
        XCTAssertEqual(try installer.uninstall(purge: false, removeAccounts: false, acknowledged: false), .nothingInstalled)
    }

    func testAPkgNeverSetUpRemovesOnlyTheHelper() throws {
        let root = try temporaryRoot()
        FileManager.default.createFile(atPath: root + SetupHelperPackage.plistPath, contents: Data(SetupHelperPackage.plist.utf8))
        let tools = RecordingTools()
        tools.answers["launchctl print"] = ToolResult(code: 0, stdout: "x = {\n}\n", stderr: "")
        tools.answers["pkgutil --pkg-info"] = ToolResult(code: 0, stdout: "", stderr: "")
        tools.answers["pkgutil --forget"] = ToolResult(code: 0, stdout: "", stderr: "")
        let engine = SetupEngine(InstallEnvironment(root: root, tools: tools, version: "0.7.4"))
        XCTAssertEqual(run(["uninstall"], engine: engine), 0, "no receipt: no acknowledgement needed")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root + SetupHelperPackage.plistPath))
        let label = "system/com.cantolla.vaultwarden-access.setup-helper"
        XCTAssertEqual(tools.calls, [
            [ "launchctl", "print", label], ["launchctl", "bootout", label],
            ["pkgutil", "--volume", root, "--pkg-info", "com.cantolla.vaultwarden-access.pkg"],
            ["pkgutil", "--volume", root, "--forget", "com.cantolla.vaultwarden-access.pkg"],
            ["pkgutil", "--volume", root, "--pkg-info", "com.cantolla.vaultwarden-access.setup-helper.pkg"],
            ["pkgutil", "--volume", root, "--forget", "com.cantolla.vaultwarden-access.setup-helper.pkg"]])
        let body = try JSONReader.parse(Data(out.last!.utf8))
        XCTAssertEqual(body["provider"], .string("not_installed"))
        XCTAssertEqual(body["setup_helper"]?["plist"], .string("removed"))
    }

    func testAForeignHelperPlistIsRetainedAndTheReceiptsKept() throws {
        let root = try temporaryRoot()
        FileManager.default.createFile(atPath: root + SetupHelperPackage.plistPath, contents: Data("<plist/>".utf8))
        let tools = RecordingTools()
        let removal = try Installer(root: root, tools: tools, out: { _ in }).removeSetupHelper()
        XCTAssertEqual(removal, SetupHelperRemoval(bootedOut: false, plist: "retained", forgotten: [],
                                                   retained: ["\(SetupHelperPackage.plistPath) (not written by this package)"]))
        XCTAssertEqual(tools.calls, [["launchctl", "print", SetupHelperPackage.service]], "no bootout of an unloaded job, no pkgutil")
        XCTAssertTrue(FileManager.default.fileExists(atPath: root + SetupHelperPackage.plistPath))
        let link = root + SetupHelperPackage.plistPath
        try FileManager.default.removeItem(atPath: link)
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/etc/hosts")
        let linked = RecordingTools()
        XCTAssertThrowsError(try Installer(root: root, tools: linked, out: { _ in }).removeSetupHelper(),
                             "a symbolic link is refused, never followed or removed")
        XCTAssertFalse(linked.calls.contains { $0.first == "pkgutil" })
        XCTAssertNotNil(try? FileManager.default.destinationOfSymbolicLink(atPath: link))
    }

    func testTheEmbeddedHelperPlistEqualsThePackagesFile() throws {
        let repository = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let file = repository.appendingPathComponent("packaging/macos/pkg/helper/\(HelperProtocol.launchdLabel).plist")
        XCTAssertEqual(SetupHelperPackage.plist, try String(contentsOf: file, encoding: .utf8))
        XCTAssertEqual(SetupHelperPackage.plistPath, "/Library/LaunchDaemons/com.cantolla.vaultwarden-access.setup-helper.plist")
    }

    func testBothPkgComponentsAreForgotten() throws {
        let repository = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let build = try String(contentsOf: repository.appendingPathComponent("scripts/macos-provider-pkg.py"), encoding: .utf8)
        for identifier in SetupHelperPackage.identifiers {
            XCTAssertTrue(build.contains("IDENTIFIER = '\(identifier)'"), identifier)
        }
    }
}

/// Records the maintenance commands the CLI dispatches.
final class FakeMaintenance: MaintenanceEngine {
    private(set) var calls: [String] = []
    var complete = true
    var error: InstallError?

    func uninstall(_ request: UninstallRequest, removeHelper: Bool) throws -> UninstallResult {
        calls.append("uninstall purge=\(request.purge) accounts=\(request.removeAccounts) ack=\(request.acknowledged) helper=\(removeHelper)")
        if let error { throw error }
        return UninstallResult(json: .object([("provider", .string(complete ? "uninstalled" : "incomplete"))]), complete: complete)
    }

    func rollback(_ request: RollbackRequest) throws -> JSON {
        calls.append("rollback to=\(request.toVersion ?? "none") confirm=\(request.confirmStateCompatible) ack=\(request.acknowledged)")
        if let error { throw error }
        return .object([("rollback", .string("switched"))])
    }
}

/// A tool runner that records argv and answers by "tool first-argument" (default: exit 1).
final class RecordingTools: ToolRunner {
    private(set) var calls: [[String]] = []
    var answers: [String: ToolResult] = [:]

    func run(_ tool: SystemTool, _ arguments: [String]) throws -> ToolResult {
        calls.append([tool.rawValue] + arguments)
        let key = tool == .pkgutil ? "pkgutil \(arguments.dropFirst(2).first ?? "")" : "\(tool.rawValue) \(arguments.first ?? "")"
        return answers[key] ?? ToolResult(code: tool == .pkgutil || tool == .launchctl && arguments.first == "print" ? 1 : 0,
                                          stdout: "", stderr: "")
    }
}
