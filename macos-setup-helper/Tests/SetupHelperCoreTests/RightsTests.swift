import XCTest
@testable import SetupHelperCore

final class RightsTests: XCTestCase {
    func testDefinitionsAreAdminOnlyUnsharedWithTheDesignTimeouts() {
        XCTAssertEqual(Right.allCases.map(\.rawValue), [
            "com.cantolla.vaultwarden-access.setup.provision", "com.cantolla.vaultwarden-access.setup.credentials",
            "com.cantolla.vaultwarden-access.setup.service", "com.cantolla.vaultwarden-access.setup.disruptive",
        ])
        let timeouts = Dictionary(uniqueKeysWithValues: Right.allCases.map { ($0, $0.definition.timeout) })
        XCTAssertEqual(timeouts, [.provision: 300, .credentials: 300, .service: 300, .disruptive: 0])
        for right in Right.allCases {
            let rule = right.definition.rule
            XCTAssertEqual(rule["class"] as? String, "user")
            XCTAssertEqual(rule["group"] as? String, "admin")
            XCTAssertEqual(rule["shared"] as? Bool, false)
            XCTAssertEqual(Set(rule.keys), ["class", "group", "shared", "timeout"])
            XCTAssertTrue(right.definition.prompt.hasPrefix("Vaultwarden Access wants to "))
        }
    }

    func testRegisteredRightsReadBackIntact() throws {
        let database = FakeDatabase()
        XCTAssertEqual(Rights.tampered(in: database), Right.allCases, "absent rights count as tampered")
        try Rights.register(in: database)
        XCTAssertEqual(Set(database.rights.keys), Set(Right.allCases.map(\.rawValue)))
        XCTAssertEqual(Rights.tampered(in: database), [])
    }

    func testAnyChangeToAnOwnedKeyIsTampering() throws {
        let changes: [(String, Any)] = [
            ("class", "allow"), ("group", "staff"), ("shared", true), ("timeout", 600),
            ("default-prompt", ["": "Something else"]), ("timeout", "300"), ("shared", 0),
        ]
        for (key, value) in changes {
            let database = FakeDatabase()
            try Rights.register(in: database)
            database.rights[Right.service.rawValue]?[key] = value
            XCTAssertEqual(Rights.tampered(in: database), [.service], "\(key)=\(value)")
        }
        let database = FakeDatabase()
        try Rights.register(in: database)
        database.rights[Right.provision.rawValue]?.removeValue(forKey: "group")
        XCTAssertEqual(Rights.tampered(in: database), [.provision])
    }

    func testARegistrationFailureIsReported() {
        let database = FakeDatabase()
        database.failWrites = true
        XCTAssertThrowsError(try Rights.register(in: database))
    }
}
