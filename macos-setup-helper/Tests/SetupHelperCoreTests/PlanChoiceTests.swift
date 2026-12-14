import XCTest
@testable import SetupHelperCore

final class PlanChoiceTests: XCTestCase {
    private let operatorUUID = "fedcba9876543210fedcba9876543210"
    private let users: [String: Int?] = ["root": 0, "sixto": 501, "nobody": -2]
    private let groups: [String: Int?] = ["wheel": 0, "staff": 20, "admin": 80]

    private func choose(users extra: [String: Int?] = [:], groups extraGroups: [String: Int?] = [:],
                        uuids: [String: String] = [:], tombstones: [Tombstone] = [],
                        random: @escaping PlanChoice.RandomUUID = { "0123456789abcdef0123456789abcdef" }) throws -> PlanValues {
        try PlanChoice.choose(version: "0.7.0", operatorUID: 501, users: users.merging(extra) { $1 },
                              groups: groups.merging(extraGroups) { $1 },
                              uuids: ["sixto": operatorUUID].merging(uuids) { $1 }, tombstones: tombstones, random: random)
    }

    func testAnEmptyRangeGivesTheProviderAndItsGroupsTheFirstNumbers() throws {
        let values = try choose()
        XCTAssertEqual([values.providerUID, values.providerGID, values.humanGID, values.agentGID], [400, 400, 401, 402])
        XCTAssertEqual([values.providerAccount, values.providerGroup, values.humanGroup, values.agentGroup],
                       ["_vwaccess", "_vwaccess", "_vwhuman", "_vwagent"])
        XCTAssertEqual(values.operatorUID, 501)
        XCTAssertEqual(values.operatorUUID, operatorUUID)
        XCTAssertNil(values.agent, "agent accounts stay manual")
    }

    func testTheProviderNumberIsFreeAsAUIDAndAsAGIDAndGroupsTakeTheLowestFreeGIDs() throws {
        let values = try choose(users: ["_a": 400, "_b": 403], groups: ["_c": 401, "_d": 402])
        XCTAssertEqual(values.providerUID, 404)
        XCTAssertEqual(values.providerGID, 404)
        XCTAssertEqual([values.humanGID, values.agentGID], [400, 403])
    }

    func testAFullRangeIsRefused() {
        let taken = Dictionary(uniqueKeysWithValues: (400...499).map { ("_u\($0)", Optional($0)) })
        XCTAssertThrowsError(try choose(users: taken)) { XCTAssertTrue("\($0)".contains("no free UID and GID in 400-499")) }
        let gids = Dictionary(uniqueKeysWithValues: (401...499).map { ("_g\($0)", Optional($0)) })
        XCTAssertThrowsError(try choose(groups: gids)) { XCTAssertTrue("\($0)".contains("no two free GIDs")) }
    }

    func testTheGeneratedUIDIsRedrawnWhenUsedOrTombstoned() throws {
        var draws = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", operatorUUID,
                     "cccccccccccccccccccccccccccccccc"]
        let values = try choose(uuids: ["other": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                                tombstones: [Tombstone(name: "_old", uid: 410, uuid: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")],
                                random: { draws.removeFirst() })
        XCTAssertEqual(values.providerUUID, "cccccccccccccccccccccccccccccccc")
        XCTAssertThrowsError(try choose(random: { self.operatorUUID })) { XCTAssertTrue("\($0)".contains("GeneratedUID")) }
    }

    func testAnOperatorWithoutAnAccountIsAMismatch() {
        XCTAssertThrowsError(try PlanChoice.choose(version: "0.7.0", operatorUID: 777, users: users, groups: groups,
                                                   uuids: [:], tombstones: [], random: { "" })) {
            XCTAssertEqual(($0 as? InstallError)?.refusal, .operatorMismatch)
        }
    }

    func testSecureRandomUUIDsAreVersion4Hex() throws {
        let first = try PlanChoice.secureRandomUUID(), second = try PlanChoice.secureRandomUUID()
        XCTAssertNotEqual(first, second)
        for value in [first, second] {
            XCTAssertEqual(value.count, 32)
            XCTAssertTrue(value.allSatisfy { $0.isHexDigit && !$0.isUppercase })
            XCTAssertEqual(Array(value)[12], "4")
            XCTAssertTrue("89ab".contains(Array(value)[16]))
        }
    }
}
