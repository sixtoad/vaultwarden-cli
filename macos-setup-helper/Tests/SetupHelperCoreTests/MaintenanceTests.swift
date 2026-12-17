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

    private let label = "system/com.cantolla.vaultwarden-access.setup-helper"
    private let ids = ["com.cantolla.vaultwarden-access.pkg", "com.cantolla.vaultwarden-access.setup-helper.pkg"]
    private let ok = ToolResult(code: 0, stdout: "", stderr: "")
    private let gone = ToolResult(code: 113, stdout: "", stderr: "Could not find service")
    private func noReceipt(_ id: String) -> ToolResult { ToolResult(code: 1, stdout: "", stderr: "No receipt for '\(id)' found at '/'.") }

    private func helperRoot(_ plist: String? = SetupHelperPackage.plist) throws -> String {
        let root = try temporaryRoot()
        if let plist { FileManager.default.createFile(atPath: root + SetupHelperPackage.plistPath, contents: Data(plist.utf8)) }
        return root
    }

    func testAPkgNeverSetUpRemovesOnlyTheHelper() throws {
        let root = try helperRoot()
        let tools = RecordingTools()
        tools.answers["launchctl print"] = [ToolResult(code: 0, stdout: "x = {\n}\n", stderr: ""), gone]
        tools.answers["pkgutil --pkg-info"] = [ok]
        tools.answers["pkgutil --forget"] = [ok]
        let engine = SetupEngine(InstallEnvironment(root: root, tools: tools, version: "0.7.4"))
        XCTAssertEqual(run(["uninstall"], engine: engine), 0, "no receipt: no acknowledgement needed")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root + SetupHelperPackage.plistPath))
        XCTAssertEqual(tools.calls, [
            ["launchctl", "print", label], ["launchctl", "bootout", label], ["launchctl", "print", label],
            ["pkgutil", "--volume", root, "--pkg-info", ids[0]], ["pkgutil", "--volume", root, "--forget", ids[0]],
            ["pkgutil", "--volume", root, "--pkg-info", ids[1]], ["pkgutil", "--volume", root, "--forget", ids[1]]])
        let body = try JSONReader.parse(Data(out.last!.utf8))
        XCTAssertEqual(body["provider"], .string("not_installed"))
        XCTAssertEqual(body["setup_helper"]?["plist"], .string("removed"))
        XCTAssertEqual(body["setup_helper"]?["launchd"], .string("booted_out"))
    }

    func testAForeignHelperPlistKeepsTheHelperLoadedAndTheReceipts() throws {
        let root = try helperRoot("<plist/>")
        let tools = RecordingTools()
        tools.answers["launchctl print"] = [ToolResult(code: 0, stdout: "x = {\n}\n", stderr: "")]
        let engine = SetupEngine(InstallEnvironment(root: root, tools: tools, version: "0.7.4"))
        XCTAssertEqual(run(["uninstall"], engine: engine), CLI.exitIncomplete)
        XCTAssertEqual(tools.calls, [], "checked before any bootout; no pkgutil")
        XCTAssertTrue(FileManager.default.fileExists(atPath: root + SetupHelperPackage.plistPath))
        let body = try JSONReader.parse(Data(out.last!.utf8))
        XCTAssertEqual(body["provider"], .string("not_installed"), "the provider summary is still printed")
        XCTAssertEqual(body["setup_helper"]?["launchd"], .string("kept"))
        XCTAssertEqual(body["setup_helper"]?["plist"], .string("retained"))
        XCTAssertEqual(body["setup_helper"]?["retained"], .strings(["\(SetupHelperPackage.plistPath) (not written by this package)"]))
    }

    func testASymlinkedHelperPlistIsRetainedNotFollowed() throws {
        let root = try helperRoot(nil)
        let link = root + SetupHelperPackage.plistPath
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: "/etc/hosts")
        let tools = RecordingTools()
        let removal = Installer(root: root, tools: tools, out: { _ in }).removeSetupHelper()
        XCTAssertEqual(removal, SetupHelperRemoval(launchd: "kept", plist: "kept",
                                                   retained: ["\(SetupHelperPackage.plistPath) (refusing symbolic link at \(link))"]))
        XCTAssertEqual(tools.calls, [])
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link), "/etc/hosts")
    }

    func testAFailedBootoutIsRetainedAndThePlistAndReceiptsKept() throws {
        for bootout in [ToolResult(code: 5, stdout: "", stderr: "Boot-out failed: 5: Input/output error"), ok] {
            out = []
            let root = try helperRoot()
            let tools = RecordingTools()
            tools.answers["launchctl print"] = [ToolResult(code: 0, stdout: "x = {\n}\n", stderr: "")]   // still loaded after bootout
            tools.answers["launchctl bootout"] = [bootout]
            let engine = SetupEngine(InstallEnvironment(root: root, tools: tools, version: "0.7.4"))
            XCTAssertEqual(run(["uninstall"], engine: engine), CLI.exitIncomplete)
            XCTAssertEqual(tools.calls, [["launchctl", "print", label], ["launchctl", "bootout", label], ["launchctl", "print", label]])
            XCTAssertTrue(FileManager.default.fileExists(atPath: root + SetupHelperPackage.plistPath))
            let body = try JSONReader.parse(Data(out.last!.utf8))
            XCTAssertEqual(body["provider"], .string("not_installed"))
            XCTAssertEqual(body["setup_helper"]?["launchd"], .string("kept"))
            XCTAssertEqual(body["setup_helper"]?["plist"], .string("kept"))
            XCTAssertEqual(body["setup_helper"]?["pkg_receipts_forgotten"], .strings([]))
            guard case .array(let items)? = body["setup_helper"]?["retained"], case .string(let first)? = items.first else {
                return XCTFail("\(body)")
            }
            XCTAssertTrue(first.hasPrefix("\(label) is still loaded after bootout (exit \(bootout.code)"), first)
        }
    }

    func testAFailedForgetIsRetained() throws {
        let root = try helperRoot(nil)
        let tools = RecordingTools()
        tools.answers["launchctl print"] = [gone]
        tools.answers["pkgutil --pkg-info"] = [ok]
        tools.answers["pkgutil --forget \(ids[0])"] = [ToolResult(code: 1, stdout: "", stderr: "Unable to forget")]
        tools.answers["pkgutil --forget \(ids[1])"] = [ok]
        let removal = Installer(root: root, tools: tools, out: { _ in }).removeSetupHelper()
        XCTAssertEqual(removal.forgotten, [ids[1]])
        XCTAssertEqual(removal.retained, ["package receipt \(ids[0]) (pkgutil --forget failed, exit 1: Unable to forget)"])
        XCTAssertEqual(removal.plist, "absent")
    }

    func testAnAbsentReceiptIsNotAFailedPkgInfo() throws {
        let root = try helperRoot(nil)
        let tools = RecordingTools()
        tools.answers["launchctl print"] = [gone]
        tools.answers["pkgutil --pkg-info \(ids[0])"] = [noReceipt(ids[0])]
        tools.answers["pkgutil --pkg-info \(ids[1])"] = [ToolResult(code: 1, stdout: "", stderr: "Error: permission denied")]
        let removal = Installer(root: root, tools: tools, out: { _ in }).removeSetupHelper()
        XCTAssertEqual(removal.forgotten, [])
        XCTAssertEqual(removal.retained, ["package receipt \(ids[1]) (pkgutil --pkg-info failed, exit 1: Error: permission denied)"])
        XCTAssertFalse(tools.calls.contains { $0.contains("--forget") })
        tools.answers["pkgutil --pkg-info \(ids[1])"] = [noReceipt(ids[1])]
        XCTAssertEqual(Installer(root: root, tools: tools, out: { _ in }).removeSetupHelper(), SetupHelperRemoval())
    }

    func testASymlinkedInstallRootIsRefusedBeforeAnyChange() throws {
        let root = try temporaryRoot()
        let elsewhere = root + "/elsewhere"
        try FileManager.default.createDirectory(atPath: elsewhere, withIntermediateDirectories: true)
        FileManager.default.createFile(atPath: elsewhere + "/installer-receipt.json", contents: Data("{}".utf8))
        try FileManager.default.createSymbolicLink(atPath: root + Layout.installRoot, withDestinationPath: elsewhere)
        let tools = RecordingTools()
        let installer = Installer(root: root, tools: tools, out: { _ in })
        XCTAssertThrowsError(try installer.uninstall(purge: true, removeAccounts: true, acknowledged: true)) {
            XCTAssertEqual(($0 as? InstallError)?.message, "refusing symbolic link at \(root)\(Layout.installRoot)")
        }
        XCTAssertThrowsError(try installer.rollback(toVersion: nil, confirmStateCompatible: true, acknowledged: true))
        XCTAssertEqual(tools.calls, [])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: elsewhere), ["installer-receipt.json"])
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

/// A tool runner that records argv and answers by "tool first-argument" (pkgutil: "pkgutil op [id]",
/// the id-specific key first). A list of answers is used in order, its last one repeated. Default: exit 1
/// for pkgutil and `launchctl print`, else 0.
final class RecordingTools: ToolRunner {
    private(set) var calls: [[String]] = []
    var answers: [String: [ToolResult]] = [:]

    func run(_ tool: SystemTool, _ arguments: [String]) throws -> ToolResult {
        calls.append([tool.rawValue] + arguments)
        let keys = tool == .pkgutil
            ? ["pkgutil \(arguments.dropFirst(2).prefix(2).joined(separator: " "))", "pkgutil \(arguments.dropFirst(2).first ?? "")"]
            : ["\(tool.rawValue) \(arguments.first ?? "")"]
        for key in keys {
            guard var list = answers[key], let first = list.first else { continue }
            if list.count > 1 { list.removeFirst(); answers[key] = list }
            return first
        }
        return ToolResult(code: tool == .pkgutil || tool == .launchctl && arguments.first == "print" ? 1 : 0, stdout: "", stderr: "")
    }
}
