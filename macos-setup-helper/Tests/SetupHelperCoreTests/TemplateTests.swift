import XCTest
@testable import SetupHelperCore

/// The helper embeds the reviewed templates; they must stay byte-identical to the
/// repository's (the parity script then proves the resolved outputs equal Python's).
final class TemplateTests: XCTestCase {
    private func repository(_ name: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("packaging/macos/native/\(name)"), encoding: .utf8)
    }

    func testEmbeddedTemplatesEqualTheRepositorysFiles() throws {
        XCTAssertEqual(Templates.plist, try repository("com.cantolla.vaultwarden-accessd.plist.in"))
        XCTAssertEqual(Templates.identities, try repository("native-identities.json.in"))
    }

    func testResolvedOutputsHaveNoPlaceholderLeft() throws {
        let values = try PlanChoice.choose(version: "0.7.0", operatorUID: 501, users: ["sixto": 501], groups: [:],
                                           uuids: ["sixto": "fedcba9876543210fedcba9876543210"], tombstones: [],
                                           random: { "0123456789abcdef0123456789abcdef" })
        let plan = try ResolvedPlan(values)
        for data in [plan.plist, plan.identities] {
            let text = String(decoding: data, as: UTF8.self)
            XCTAssertFalse(text.contains("@"), text)
        }
        XCTAssertTrue(String(decoding: plan.plist, as: UTF8.self).contains("/Library/VaultwardenAccess/versions/0.7.0/vaultwarden-accessd"))
    }
}
