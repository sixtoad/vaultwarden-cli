import XCTest
@testable import SetupHelperCore

/// The installer-backed host's file steps on a temporary root (no receipt needed).
final class CredentialHostTests: XCTestCase {
    private var root = ""
    private var state: String { "\(root)\(Layout.installRoot)/state" }
    private var host: InstallerCredentialHost {
        InstallerCredentialHost(installer: Installer(root: root, tools: ProcessToolRunner.fakes(in: "/nonexistent"), out: { _ in }))
    }

    override func setUpWithError() throws {
        root = try FileManager.default.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                           appropriateFor: URL(fileURLWithPath: NSTemporaryDirectory()), create: true)
            .resolvingSymlinksInPath().path
        addTeardownBlock { [root] in try? FileManager.default.removeItem(atPath: root) }
        try FileManager.default.createDirectory(atPath: state, withIntermediateDirectories: true)
    }

    func testTheStagedFileIsInstalledOnceAndNeverReplaces() throws {
        FileManager.default.createFile(atPath: "\(state)/.staged", contents: Data("one".utf8))
        try host.installStateFile(staged: ".staged", as: "backend.json")
        XCTAssertEqual(try host.readStateFile("backend.json"), Data("one".utf8))
        XCTAssertNil(try host.readStateFile(".staged"))
        FileManager.default.createFile(atPath: "\(state)/.staged", contents: Data("two".utf8))
        XCTAssertThrowsError(try host.installStateFile(staged: ".staged", as: "backend.json")) {
            XCTAssertEqual(($0 as? InstallError)?.refusal, .exists)
        }
        XCTAssertEqual(try host.readStateFile("backend.json"), Data("one".utf8))
        for name in ["../x", "a/b", "", ".."] {
            XCTAssertThrowsError(try host.readStateFile(name), name)
        }
    }

    func testRemovingAStaleStagingFileNeverFollowsALink() throws {
        let outside = "\(root)/outside"
        FileManager.default.createFile(atPath: outside, contents: Data("keep".utf8))
        try FileManager.default.createSymbolicLink(atPath: "\(state)/.staged", withDestinationPath: outside)
        try host.removeStaged(".staged")
        XCTAssertNil(lstatInfo("\(state)/.staged"))
        XCTAssertEqual(FileManager.default.contents(atPath: outside), Data("keep".utf8))
        XCTAssertNoThrow(try host.removeStaged(".staged"), "absent is fine")
        XCTAssertThrowsError(try host.activeProvider()) { XCTAssertEqual(($0 as? InstallError)?.refusal, .notInstalled) }
    }
}
