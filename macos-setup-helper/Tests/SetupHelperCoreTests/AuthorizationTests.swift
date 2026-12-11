import XCTest
@testable import SetupHelperCore

final class AuthorizationTests: XCTestCase {
    /// §6.2: every verb has exactly one right, and `status` has none.
    func testEveryVerbHasTheRightOfTheDesignTable() {
        let expected: [Verb: Right?] = [
            .status: nil,
            .providerSetup: .provision, .operatorAdd: .provision,
            .tlsCreate: .credentials, .backendInstall: .credentials, .secretStore: .credentials, .companionEnroll: .credentials,
            .serviceStart: .service,
            .serviceStop: .disruptive, .companionGrantAdmin: .disruptive,
        ]
        XCTAssertEqual(Set(expected.keys), Set(Verb.allCases))
        for verb in Verb.allCases { XCTAssertEqual(verb.right, expected[verb]!, verb.rawValue) }
        XCTAssertEqual(Set(Verb.allCases.compactMap(\.right)), Set(Right.allCases), "every right guards a verb")
    }

    func testTheGrantedRightIsTheVerbsAndOutcomesMapToRefusals() {
        let cases: [(AuthorizationOutcome, Refusal?)] = [
            (.granted, nil), (.canceled, .canceled), (.denied, .denied), (.failed(-60008), .internal),
        ]
        for verb in Verb.allCases where verb.right != nil {
            for (outcome, refusal) in cases {
                let authorizer = FakeAuthorizer()
                authorizer.outcome = outcome
                XCTAssertEqual(check(verb, authorizer), refusal, "\(verb) \(outcome)")
                XCTAssertEqual(authorizer.asked.map(\.0), [verb.right!])
                XCTAssertEqual(authorizer.asked.first?.1, externalForm)
            }
        }
    }

    func testStatusNeverAsksForAnything() {
        let authorizer = FakeAuthorizer()
        authorizer.outcome = .denied
        XCTAssertNil(AuthorizationPolicy.check(.status, externalForm: Data(), rightsIntact: false, authorizer: authorizer))
        XCTAssertTrue(authorizer.asked.isEmpty)
    }

    func testTamperedRightsOrAMalformedExternalFormRefuseWithoutPrompting() {
        let authorizer = FakeAuthorizer()
        XCTAssertEqual(AuthorizationPolicy.check(.serviceStart, externalForm: externalForm, rightsIntact: false,
                                                 authorizer: authorizer), .rightsTampered)
        for form in [Data(), Data(count: 31), Data(count: 33)] {
            XCTAssertEqual(AuthorizationPolicy.check(.serviceStart, externalForm: form, rightsIntact: true,
                                                     authorizer: authorizer), .invalidRequest)
        }
        XCTAssertTrue(authorizer.asked.isEmpty)
    }

    private func check(_ verb: Verb, _ authorizer: FakeAuthorizer) -> Refusal? {
        AuthorizationPolicy.check(verb, externalForm: externalForm, rightsIntact: true, authorizer: authorizer)
    }
}
