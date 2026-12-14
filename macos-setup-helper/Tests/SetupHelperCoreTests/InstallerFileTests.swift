import XCTest
@testable import SetupHelperCore

/// File-system rules of the port that the parity scenarios do not reach.
final class InstallerFileTests: XCTestCase {
    private var root = ""

    override func setUpWithError() throws {
        root = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                           appropriateFor: URL(fileURLWithPath: NSTemporaryDirectory()), create: true)
            .resolvingSymlinksInPath().path
        addTeardownBlock { [root] in try? FileManager.default.removeItem(atPath: root) }
    }

    private func make(_ relative: String, file: Bool = false, mode: Int = 0o755) throws {
        let path = "\(root)/\(relative)"
        if file {
            try FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: path, contents: Data("x".utf8))
        } else {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        }
        chmod(path, mode_t(mode))
    }

    private func engine(_ version: String) -> SetupEngine {
        SetupEngine(InstallEnvironment(root: root, tools: ProcessToolRunner.fakes(in: "/nonexistent"), version: version))
    }

    func testRemoveTreeNeverFollowsALinkOutOfTheTree() throws {
        try make("outside/keep", file: true)
        try make("tree/sub/file", file: true, mode: 0o444)
        try make("tree/ro", mode: 0o555)
        try FileManager.default.createSymbolicLink(atPath: "\(root)/tree/sub/link", withDestinationPath: "\(root)/outside")
        try removeTree("\(root)/tree")
        XCTAssertFalse(FileManager.default.fileExists(atPath: "\(root)/tree"))
        XCTAssertTrue(FileManager.default.fileExists(atPath: "\(root)/outside/keep"))
        try FileManager.default.createSymbolicLink(atPath: "\(root)/link", withDestinationPath: "\(root)/outside")
        XCTAssertThrowsError(try removeTree("\(root)/link")) { XCTAssertTrue("\($0)".contains("not a real directory")) }
        XCTAssertTrue(FileManager.default.fileExists(atPath: "\(root)/outside/keep"))
    }

    func testPruningKeepsTheCurrentAndTheNewestOlderHelper() throws {
        let libexec = "Library/VaultwardenAccess/libexec"
        for version in ["0.6.0", "0.6.9", "0.7.0", "0.7.1", "0.8.0"] { try make("\(libexec)/\(version)/vw-setup-helper", file: true) }
        try make("\(libexec)/notes")
        try FileManager.default.createSymbolicLink(atPath: "\(root)/\(libexec)/current", withDestinationPath: "0.7.1")
        try FileManager.default.createSymbolicLink(atPath: "\(root)/\(libexec)/0.5.0", withDestinationPath: "\(root)/outside")
        try make("outside/keep", file: true)
        XCTAssertEqual(try engine("0.7.1").pruneHelperVersions(), ["0.6.0", "0.6.9"])
        let left = try FileManager.default.contentsOfDirectory(atPath: "\(root)/\(libexec)").sorted()
        XCTAssertEqual(left, ["0.5.0", "0.7.0", "0.7.1", "0.8.0", "current", "notes"],
                       "a newer helper, a link and an unknown name are never pruned")
        XCTAssertTrue(FileManager.default.fileExists(atPath: "\(root)/outside/keep"))
        XCTAssertEqual(try engine("0.7.1").pruneHelperVersions(), [], "idempotent")
    }

    func testCodeTrustRefusesWritableLinkedOrForeignFiles() throws {
        let installer = Installer(root: root, tools: ProcessToolRunner.fakes(in: "/nonexistent"), out: { _ in })
        chmod(root, 0o755)
        try make("pkg/provider/bin", file: true, mode: 0o555)
        try make("pkg/provider", mode: 0o755)
        try make("pkg", mode: 0o755)
        let me = getuid()
        XCTAssertNoThrow(try installer.checkCodeTrust(["/pkg/provider/bin"], owners: [0, me]))
        XCTAssertThrowsError(try installer.checkCodeTrust(["/pkg/provider/bin"], owners: [0])) {
            XCTAssertTrue("\($0)".contains("can be changed by a non-root account"))
        }
        chmod("\(root)/pkg/provider", 0o775)
        XCTAssertThrowsError(try installer.checkCodeTrust(["/pkg/provider/bin"], owners: [0, me]), "a group-writable ancestor")
        chmod("\(root)/pkg/provider", 0o755)
        try FileManager.default.createSymbolicLink(atPath: "\(root)/pkg/link", withDestinationPath: "provider/bin")
        XCTAssertThrowsError(try installer.checkCodeTrust(["/pkg/link"], owners: [0, me])) { XCTAssertTrue("\($0)".contains("symbolic link")) }
        let acl = Process()
        acl.executableURL = URL(fileURLWithPath: "/bin/chmod")
        acl.arguments = ["+a", "everyone deny delete", "\(root)/pkg/provider/bin"]
        try acl.run()
        acl.waitUntilExit()
        XCTAssertEqual(acl.terminationStatus, 0)
        XCTAssertThrowsError(try installer.checkCodeTrust(["/pkg/provider/bin"], owners: [0, me])) {
            XCTAssertTrue("\($0)".contains("access control list"), "\($0)")
        }
    }

    func testASecondMutatingRunIsBusy() throws {
        try make("Library")
        let installer = Installer(root: root, tools: ProcessToolRunner.fakes(in: "/nonexistent"), out: { _ in })
        try installer.withInstallerLock {
            XCTAssertThrowsError(try installer.withInstallerLock { }) { XCTAssertEqual(($0 as? InstallError)?.refusal, .busy) }
        }
        XCTAssertNoThrow(try installer.withInstallerLock { }, "released")
    }
}
