import Foundation

/// A JSON value as the Python installer sees it: objects keep their key order,
/// booleans are not numbers. Receipts, identity records and bundle manifests go
/// through this type so the bytes the helper writes are the bytes
/// `json.dumps(..., indent=2[, sort_keys=True])` writes (design §3.4: receipt
/// schema 2 and native-identities.json unchanged).
public indirect enum JSON: Equatable {
    case null
    case bool(Bool)
    case int(Int)
    case double(Double)
    case string(String)
    case array([JSON])
    case object([(String, JSON)])

    public static func == (lhs: JSON, rhs: JSON) -> Bool {
        switch (lhs, rhs) {
        case (.null, .null): return true
        case let (.bool(a), .bool(b)): return a == b
        case let (.int(a), .int(b)): return a == b
        case let (.double(a), .double(b)): return a == b
        case let (.string(a), .string(b)): return a == b
        case let (.array(a), .array(b)): return a == b
        // Python dict equality ignores order; so does this.
        case let (.object(a), .object(b)):
            guard a.count == b.count else { return false }
            let right = Dictionary(b, uniquingKeysWith: { first, _ in first })
            return a.allSatisfy { right[$0.0] == $0.1 }
        default: return false
        }
    }

    public subscript(key: String) -> JSON? {
        guard case .object(let pairs) = self else { return nil }
        return pairs.first { $0.0 == key }?.1
    }

    public var string: String? { if case .string(let value) = self { return value } else { return nil } }
    public var int: Int? { if case .int(let value) = self { return value } else { return nil } }
    public var bool: Bool? { if case .bool(let value) = self { return value } else { return nil } }
    public var array: [JSON]? { if case .array(let value) = self { return value } else { return nil } }
    public var pairs: [(String, JSON)]? { if case .object(let value) = self { return value } else { return nil } }
    public var keys: [String] { pairs?.map(\.0) ?? [] }

    /// Replaces or appends one key (Python `d[key] = value`, which keeps the original position).
    public mutating func set(_ key: String, _ value: JSON) {
        guard case .object(var pairs) = self else { return }
        if let index = pairs.firstIndex(where: { $0.0 == key }) {
            pairs[index].1 = value
        } else {
            pairs.append((key, value))
        }
        self = .object(pairs)
    }

    public mutating func remove(_ key: String) {
        guard case .object(let pairs) = self else { return }
        self = .object(pairs.filter { $0.0 != key })
    }

    public static func strings(_ values: [String]) -> JSON { .array(values.map(JSON.string)) }

    /// The Foundation form, for `JSONSerialization` (P2's status body).
    public var foundation: Any {
        switch self {
        case .null: return NSNull()
        case .bool(let value): return value
        case .int(let value): return value
        case .double(let value): return value
        case .string(let value): return value
        case .array(let items): return items.map(\.foundation)
        case .object(let pairs): return Dictionary(pairs.map { ($0.0, $0.1.foundation) }, uniquingKeysWith: { _, last in last })
        }
    }

    /// `json.dumps(value, indent=2, ensure_ascii=True, sort_keys=sortKeys)`.
    public func encoded(sortKeys: Bool) -> String {
        var out = ""
        write(&out, level: 0, sortKeys: sortKeys)
        return out
    }

    private func write(_ out: inout String, level: Int, sortKeys: Bool) {
        switch self {
        case .null: out += "null"
        case .bool(let value): out += value ? "true" : "false"
        case .int(let value): out += String(value)
        case .double(let value): out += value == value.rounded() && abs(value) < 1e16 ? String(format: "%.1f", value) : String(value)
        case .string(let value): JSON.quote(value, into: &out)
        case .array(let items):
            if items.isEmpty { out += "[]"; return }
            out += "["
            for (index, item) in items.enumerated() {
                out += (index == 0 ? "\n" : ",\n") + String(repeating: "  ", count: level + 1)
                item.write(&out, level: level + 1, sortKeys: sortKeys)
            }
            out += "\n" + String(repeating: "  ", count: level) + "]"
        case .object(let pairs):
            if pairs.isEmpty { out += "{}"; return }
            let ordered = sortKeys ? pairs.sorted { $0.0.unicodeScalars.lexicographicallyPrecedes($1.0.unicodeScalars) } : pairs
            out += "{"
            for (index, pair) in ordered.enumerated() {
                out += (index == 0 ? "\n" : ",\n") + String(repeating: "  ", count: level + 1)
                JSON.quote(pair.0, into: &out)
                out += ": "
                pair.1.write(&out, level: level + 1, sortKeys: sortKeys)
            }
            out += "\n" + String(repeating: "  ", count: level) + "}"
        }
    }

    /// Python's `ensure_ascii=True` string form.
    static func quote(_ text: String, into out: inout String) {
        out += "\""
        for unit in text.utf16 {
            switch unit {
            case 0x22: out += "\\\""
            case 0x5C: out += "\\\\"
            case 0x0A: out += "\\n"
            case 0x0D: out += "\\r"
            case 0x09: out += "\\t"
            case 0x08: out += "\\b"
            case 0x0C: out += "\\f"
            case 0x20...0x7E: out += String(UnicodeScalar(UInt8(unit)))
            default: out += String(format: "\\u%04x", unit)
            }
        }
        out += "\""
    }
}

/// A strict JSON reader (RFC 8259) that keeps object key order and rejects
/// trailing data and NaN. Duplicate keys keep the last value, as Python does.
public enum JSONReader {
    public struct Failure: Error {}

    public static func parse(_ data: Data) throws -> JSON {
        guard let text = String(data: data, encoding: .utf8) else { throw Failure() }
        var parser = Parser(scalars: Array(text.unicodeScalars))
        parser.skipSpace()
        let value = try parser.value(depth: 0)
        parser.skipSpace()
        guard parser.index == parser.scalars.count else { throw Failure() }
        return value
    }

    private struct Parser {
        let scalars: [Unicode.Scalar]
        var index = 0

        mutating func skipSpace() {
            while index < scalars.count, [" ", "\t", "\n", "\r"].contains(scalars[index]) { index += 1 }
        }

        mutating func expect(_ literal: String) throws {
            for scalar in literal.unicodeScalars {
                guard index < scalars.count, scalars[index] == scalar else { throw Failure() }
                index += 1
            }
        }

        mutating func value(depth: Int) throws -> JSON {
            guard depth < 64, index < scalars.count else { throw Failure() }
            switch scalars[index] {
            case "{": return try object(depth: depth)
            case "[": return try array(depth: depth)
            case "\"": return .string(try string())
            case "t": try expect("true"); return .bool(true)
            case "f": try expect("false"); return .bool(false)
            case "n": try expect("null"); return .null
            default: return try number()
            }
        }

        mutating func object(depth: Int) throws -> JSON {
            index += 1
            var pairs: [(String, JSON)] = []
            skipSpace()
            if index < scalars.count, scalars[index] == "}" { index += 1; return .object(pairs) }
            while true {
                skipSpace()
                guard index < scalars.count, scalars[index] == "\"" else { throw Failure() }
                let key = try string()
                skipSpace()
                try expect(":")
                skipSpace()
                let item = try value(depth: depth + 1)
                if let existing = pairs.firstIndex(where: { $0.0 == key }) { pairs[existing].1 = item } else { pairs.append((key, item)) }
                skipSpace()
                guard index < scalars.count else { throw Failure() }
                if scalars[index] == "," { index += 1; continue }
                if scalars[index] == "}" { index += 1; return .object(pairs) }
                throw Failure()
            }
        }

        mutating func array(depth: Int) throws -> JSON {
            index += 1
            var items: [JSON] = []
            skipSpace()
            if index < scalars.count, scalars[index] == "]" { index += 1; return .array(items) }
            while true {
                skipSpace()
                items.append(try value(depth: depth + 1))
                skipSpace()
                guard index < scalars.count else { throw Failure() }
                if scalars[index] == "," { index += 1; continue }
                if scalars[index] == "]" { index += 1; return .array(items) }
                throw Failure()
            }
        }

        mutating func string() throws -> String {
            index += 1
            var units: [UInt16] = []
            while true {
                guard index < scalars.count else { throw Failure() }
                let scalar = scalars[index]
                index += 1
                if scalar == "\"" { break }
                if scalar.value < 0x20 { throw Failure() }
                if scalar != "\\" { units.append(contentsOf: String(scalar).utf16); continue }
                guard index < scalars.count else { throw Failure() }
                let escape = scalars[index]
                index += 1
                switch escape {
                case "\"": units.append(0x22)
                case "\\": units.append(0x5C)
                case "/": units.append(0x2F)
                case "b": units.append(0x08)
                case "f": units.append(0x0C)
                case "n": units.append(0x0A)
                case "r": units.append(0x0D)
                case "t": units.append(0x09)
                case "u":
                    guard index + 4 <= scalars.count,
                          let unit = UInt16(String(String.UnicodeScalarView(scalars[index..<index + 4])), radix: 16) else { throw Failure() }
                    index += 4
                    units.append(unit)
                default: throw Failure()
                }
            }
            return String(decoding: units, as: UTF16.self)
        }

        mutating func number() throws -> JSON {
            let start = index
            if index < scalars.count, scalars[index] == "-" { index += 1 }
            guard index < scalars.count, ("0"..."9").contains(scalars[index]) else { throw Failure() }
            if scalars[index] == "0" {
                index += 1
            } else {
                while index < scalars.count, ("0"..."9").contains(scalars[index]) { index += 1 }
            }
            var integral = true
            if index < scalars.count, scalars[index] == "." {
                integral = false
                index += 1
                let digits = index
                while index < scalars.count, ("0"..."9").contains(scalars[index]) { index += 1 }
                guard index > digits else { throw Failure() }
            }
            if index < scalars.count, scalars[index] == "e" || scalars[index] == "E" {
                integral = false
                index += 1
                if index < scalars.count, scalars[index] == "+" || scalars[index] == "-" { index += 1 }
                let digits = index
                while index < scalars.count, ("0"..."9").contains(scalars[index]) { index += 1 }
                guard index > digits else { throw Failure() }
            }
            let text = String(String.UnicodeScalarView(scalars[start..<index]))
            if integral, let value = Int(text) { return .int(value) }
            guard let value = Double(text), value.isFinite else { throw Failure() }
            return .double(value)
        }
    }
}
