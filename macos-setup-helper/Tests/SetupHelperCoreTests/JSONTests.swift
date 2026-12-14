import XCTest
@testable import SetupHelperCore

final class JSONTests: XCTestCase {
    func testEncodingFollowsPythonsIndentedDumps() {
        let value: JSON = .object([("b", .array([.int(1), .bool(true), .null])), ("a", .string("é\"/\\\n\u{1}")),
                                   ("c", .object([])), ("d", .array([]))])
        XCTAssertEqual(value.encoded(sortKeys: true), """
            {
              "a": "\\u00e9\\"/\\\\\\n\\u0001",
              "b": [
                1,
                true,
                null
              ],
              "c": {},
              "d": []
            }
            """)
        XCTAssertEqual(JSON.string("😀").encoded(sortKeys: true), #""\ud83d\ude00""#)
    }

    func testParsingKeepsOrderAndRejectsWhatPythonRejectsHere() throws {
        let parsed = try JSONReader.parse(Data(#"{"z": 1, "a": [true, null, "\u00e9\ud83d\ude00"], "n": -2.5e1}"#.utf8))
        XCTAssertEqual(parsed.keys, ["z", "a", "n"])
        XCTAssertEqual(parsed["a"]?.array?[2], .string("é😀"))
        XCTAssertEqual(parsed["n"], .double(-25))
        for bad in ["", "{", "{\"a\":}", "[1,]", "{\"a\":1,}", "01", "\"\u{1}\"", "{} x", "nul", "\"\\x\""] {
            XCTAssertThrowsError(try JSONReader.parse(Data(bad.utf8)), bad)
        }
        XCTAssertEqual(try JSONReader.parse(Data(#"{"a": 1, "b": 2}"#.utf8)), try JSONReader.parse(Data(#"{"b": 2, "a": 1}"#.utf8)))
    }
}
