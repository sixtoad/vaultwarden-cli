import Foundation
import XCTest
@testable import NativeContract

/// The companion's side of the setup helper protocol (#107 P5, design §3.10).
final class SetupHelperContractTests: XCTestCase {
    func testTheWireConstantsMatchTheHelper() throws {
        XCTAssertEqual(SetupWire.machServiceName, "9884BZY594.dev.vaultwarden.companion.setup")
        XCTAssertTrue(SetupWire.machServiceName.hasPrefix(SetupWire.appGroup + "."))
        // The helper's own declarations, read as text so the two packages stay apart.
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let verb = try String(contentsOf: root.appendingPathComponent("macos-setup-helper/Sources/SetupHelperCore/Verb.swift"),
                              encoding: .utf8)
        XCTAssertTrue(verb.contains("machServiceName = \"\(SetupWire.machServiceName)\""))
        for name in SetupWire.verbs where name != "status" {
            XCTAssertTrue(verb.contains("= \"\(name)\"") || verb.contains("case \(name)"), name)
        }
        for refusal in SetupWire.refusals {
            XCTAssertTrue(verb.contains("\"\(refusal)\"") || verb.contains("case \(refusal)") || verb.contains("case `\(refusal)`"),
                          refusal)
        }
        let interface = try String(contentsOf: root.appendingPathComponent(
            "macos-setup-helper/Sources/SetupHelperCore/XPCInterface.swift"), encoding: .utf8)
        XCTAssertTrue(interface.contains("@objc(VWSetupHelper)"))
        XCTAssertTrue(interface.contains("func hello(reply: @escaping (String, Int, String) -> Void)"))
        XCTAssertTrue(interface.contains("func call(verb: String, request: Data, authorization: Data, secret: FileHandle?,"))
        let entitlements = try Data(contentsOf: root.appendingPathComponent("companion/macos/Runner/Release.entitlements"))
        let plist = try PropertyListSerialization.propertyList(from: entitlements, format: nil) as? [String: Any]
        XCTAssertEqual(plist?["com.apple.security.application-groups"] as? [String], [SetupWire.appGroup])
    }

    func testUnknownRefusalsBecomeInternal() {
        XCTAssertNil(SetupWire.refusal(nil))
        XCTAssertEqual(SetupWire.refusal("canceled"), "canceled")
        XCTAssertEqual(SetupWire.refusal("Canceled"), "internal")
        XCTAssertEqual(SetupWire.refusal("a free text from somewhere"), "internal")
    }

    func testCallArgumentsAreClosed() {
        XCTAssertEqual(SetupCallArguments(["verb": "status", "request": "{}"]),
                       SetupCallArguments(["verb": "status", "request": "{}"]))
        XCTAssertNotNil(SetupCallArguments(["verb": "secret.store", "request": "{\"record\":\"x\"}", "pipe": 3]))
        let refused: [Any?] = [
            nil, "status", ["verb": "status"], ["verb": "uninstall", "request": "{}"],
            ["verb": "status", "request": "[]"], ["verb": "status", "request": "not json"],
            ["verb": "status", "request": ""], ["verb": "status", "request": "{}", "extra": 1],
            ["verb": "status", "request": "{}", "pipe": 3],
            ["verb": "secret.store", "request": "{}"],
            ["verb": "secret.store", "request": "{}", "pipe": "3"],
            ["verb": "status", "request": "{\"x\":\"" + String(repeating: "a", count: 16 * 1024) + "\"}"],
        ]
        for value in refused { XCTAssertNil(SetupCallArguments(value), "\(String(describing: value))") }
    }

    func testHelloVersions() {
        XCTAssertEqual(SetupHello.evaluate(protocolVersion: 1, minimumCompanion: "0.2.0", companion: "0.2.0"), .ok)
        XCTAssertEqual(SetupHello.evaluate(protocolVersion: 2, minimumCompanion: "0.2.0", companion: "0.3.1"), .ok)
        XCTAssertEqual(SetupHello.evaluate(protocolVersion: 0, minimumCompanion: "0.2.0", companion: "0.2.0"), .helperTooOld)
        XCTAssertEqual(SetupHello.evaluate(protocolVersion: 1, minimumCompanion: "0.3.0", companion: "0.2.9"), .companionTooOld)
        XCTAssertEqual(SetupHello.evaluate(protocolVersion: 1, minimumCompanion: "0.2.0", companion: "0.2.0-rc.1"),
                       .companionTooOld)
        XCTAssertEqual(SetupHello.evaluate(protocolVersion: 1, minimumCompanion: "x", companion: "0.2.0"), .companionTooOld)
        XCTAssertTrue(SetupVersion("1.10.0")! > SetupVersion("1.9.9")!)
        for text in ["", "1.0", "01.0.0", "1.0.0-", "v1.0.0"] { XCTAssertNil(SetupVersion(text), text) }
    }

    func testFetchIsHTTPSGetOrFormPostOnly() {
        let post: [String: Any] = ["method": "POST", "url": "https://vault.example.test/identity/connect/token",
                                   "authorization": "", "contentType": "application/x-www-form-urlencoded",
                                   "body": Data("grant_type=client_credentials".utf8)]
        let get: [String: Any] = ["method": "GET", "url": "https://vault.example.test/api/accounts/profile",
                                  "authorization": "Bearer t", "contentType": "", "body": Data()]
        XCTAssertNotNil(SetupFetch(post))
        XCTAssertNotNil(SetupFetch(get))
        let variants: [[String: Any]] = [
            post.merging(["url": "http://vault.example.test/x"]) { $1 },
            post.merging(["url": "https://user@vault.example.test/x"]) { $1 },
            post.merging(["method": "PUT"]) { $1 },
            post.merging(["contentType": "application/json"]) { $1 },
            post.merging(["body": Data()]) { $1 },
            post.merging(["body": Data(count: 16 * 1024 + 1)]) { $1 },
            get.merging(["body": Data([1])]) { $1 },
            get.merging(["authorization": "Basic x"]) { $1 },
            get.merging(["authorization": "Bearer t\r\nX: y"]) { $1 },
            get.merging(["extra": true]) { $1 },
        ]
        for value in variants { XCTAssertNil(SetupFetch(value), "\(value)") }
    }

    func testPrerequisites() {
        XCTAssertTrue(SetupEnvironment.supported(arm64: true, macOSMajor: 14))
        XCTAssertTrue(SetupEnvironment.supported(arm64: true, macOSMajor: 27))
        XCTAssertFalse(SetupEnvironment.supported(arm64: true, macOSMajor: 13))
        XCTAssertFalse(SetupEnvironment.supported(arm64: false, macOSMajor: 27))
    }
}
