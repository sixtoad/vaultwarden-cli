import XCTest
@testable import SetupHelperCore

final class CallerPolicyTests: XCTestCase {
    func testTheTeamsCompanionInTheConsoleSessionIsAcceptedAsItsAuditTokenUID() {
        let result = CallerPolicy.evaluate(companionFacts(uid: 502))
        XCTAssertEqual(try result.get().uid, 502)
        XCTAssertEqual(try result.get().version, "0.7.0")
    }

    func testAnotherTeamOrIdentifierOrAFailedStrictCheckIsRefused() {
        for facts in [companionFacts(team: "ABCDEFGHIJ"), companionFacts(team: nil),
                      companionFacts(identifier: "dev.vaultwarden.other"), companionFacts(identifier: nil),
                      companionFacts(valid: false)] {
            XCTAssertEqual(refusal(facts), .callerRefused, "\(facts)")
        }
    }

    func testCompanionsBelowTheFloorOrWithoutAVersionAreTooOld() {
        XCTAssertEqual(CallerRequirement.minimumCompanionVersion, "0.2.0")
        // 0.1.x is the companion before the wizard (P5, design §3.10 D3).
        for version in ["0.1.0", "0.1.9", "0.2.0-rc.1", "0.0.0", "", "1.0", "v1.0.0", "02.0.0", nil] as [String?] {
            XCTAssertEqual(refusal(companionFacts(version: version)), .companionTooOld, "\(String(describing: version))")
        }
        for version in ["0.2.0", "0.2.1", "1.0.0-beta.1", "10.0.0"] {
            XCTAssertNoThrow(try CallerPolicy.evaluate(companionFacts(version: version)).get(), version)
        }
    }

    func testACallerOutsideTheConsoleSessionIsRefused() {
        XCTAssertEqual(refusal(companionFacts(console: false)), .callerRefused)
    }

    func testIdentityIsCheckedBeforeVersionAndSession() {
        XCTAssertEqual(refusal(companionFacts(team: "ABCDEFGHIJ", version: "0.0.1", console: false)), .callerRefused)
    }

    func testFactsThatCannotBeReadRefuse() {
        let verifier = FakeVerifier()
        verifier.result = .failure(TestError())
        XCTAssertEqual(refusal(verifier), .callerRefused)
    }

    func testTheRequirementIsTheTeamsDeveloperIDAndTheCompanionIdentifier() {
        XCTAssertEqual(CallerRequirement.text, """
            anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
            and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
            and certificate leaf[subject.OU] = "9884BZY594" and identifier "dev.vaultwarden.companionSlice"
            """)
    }

    func testVersionOrdering() {
        let ordered = ["0.0.1", "0.1.0-alpha", "0.1.0-beta", "0.1.0", "0.2.0", "1.0.0-rc.1", "1.0.0", "1.10.0"]
        let parsed = ordered.compactMap(SemanticVersion.init)
        XCTAssertEqual(parsed.count, ordered.count)
        XCTAssertEqual(parsed, parsed.sorted())
        for (index, version) in parsed.enumerated().dropFirst() { XCTAssertLessThan(parsed[index - 1], version) }
        for bad in ["1.0.0-", "1.0.0-a..b", "1.0.0-a_b", "1.0.0.0", "-1.0.0", "1.0.x", "1234567890.0.0"] {
            XCTAssertNil(SemanticVersion(bad), bad)
        }
    }

    private func refusal(_ facts: CallerFacts) -> Refusal? {
        if case .failure(let refusal) = CallerPolicy.evaluate(facts) { return refusal }
        return nil
    }

    private func refusal(_ verifier: CallerVerifier) -> Refusal? {
        if case .failure(let refusal) = CallerPolicy.evaluate(verifier) { return refusal }
        return nil
    }
}
