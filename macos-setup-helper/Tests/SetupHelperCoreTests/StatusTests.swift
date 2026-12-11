import XCTest
@testable import SetupHelperCore

final class StatusTests: XCTestCase {
    private let caller = Caller(uid: 501, version: "0.7.0", cdhashDigest: "")

    private func report(_ result: Result<Data?, Error>) -> [String: Any] {
        let report = StatusReport.make(caller: caller, helperVersion: "0.7.0", probe: FakeProbe(result: result))
        return object(try! JSONSerialization.data(withJSONObject: report))
    }

    func testNoReceiptMeansNotInstalledAndNotTheOperator() {
        let body = report(.success(nil))
        XCTAssertEqual(body["receipt"] as? String, "absent")
        XCTAssertEqual(body["operator_is_caller"] as? Bool, false)
        XCTAssertEqual(body["protocol_version"] as? Int, 1)
    }

    func testAnUnreadableOrMalformedReceiptSaysSo() {
        for result: Result<Data?, Error> in [.failure(TestError()), .success(Data("[]".utf8)), .success(Data("{".utf8)),
                                             .success(Data(#"{"schema": 2}"#.utf8))] {
            let body = report(result)
            XCTAssertEqual(body["receipt"] as? String, "unreadable")
            XCTAssertNil(body["operator_is_caller"])
        }
    }

    func testTheOperatorUIDMayBeANumberOrADecimalString() {
        for (uid, expected) in [("501", true), ("502", false), ("+501", false), ("", false), ("5O1", false)] {
            let receipt = #"{"schema": 2, "inputs": {"operator_uid": "\#(uid)"}}"#
            XCTAssertEqual(report(.success(Data(receipt.utf8)))["operator_is_caller"] as? Bool, expected, uid)
        }
        let numeric = #"{"schema": 2, "status": "installed", "inputs": {"operator_uid": 501}}"#
        let body = report(.success(Data(numeric.utf8)))
        XCTAssertEqual(body["operator_is_caller"] as? Bool, true)
        XCTAssertEqual(body["receipt_status"] as? String, "installed")
        XCTAssertTrue(body["active_version"] is NSNull)
    }
}
