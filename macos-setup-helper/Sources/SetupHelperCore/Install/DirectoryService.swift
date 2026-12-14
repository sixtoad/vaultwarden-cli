import Foundation

/// The directory-service reads of the Python installer (`:288-344`), same argv and parsing.
extension Installer {
    static let recordNotFound: Int32 = 56  // eDSRecordNotFound: the only dscl failure meaning "no such record"

    /// [record: value or nil]. dscl prints a record lacking the attribute as a bare name.
    func list(_ kind: String, _ attribute: String) throws -> [String: String?] {
        let result = try tool(.dscl, [".", "-list", "/\(kind)", attribute], mutating: false)
        var records: [String: String?] = [:]
        for line in result.stdout.split(separator: "\n") {
            let trimmed = line.drop { $0 == " " || $0 == "\t" }
            guard let name = trimmed.split(whereSeparator: { $0 == " " || $0 == "\t" }).first else { continue }
            let rest = trimmed.dropFirst(name.count).trimmingCharacters(in: .whitespaces)
            records[String(name)] = rest.isEmpty ? .none : .some(rest)
        }
        return records
    }

    static func numbers(_ records: [String: String?]) -> [String: Int?] {
        records.mapValues { value in
            guard let value, !value.isEmpty else { return nil }
            let digits = value.hasPrefix("-") ? String(value.dropFirst()) : value
            guard !digits.isEmpty, digits.allSatisfy(PlanRules.isDigit) else { return nil }
            return Int(value)
        }
    }

    /// [name: UID, or nil for a record without a numeric UniqueID (half-created)].
    func users() throws -> [String: Int?] { Self.numbers(try list("Users", "UniqueID")) }
    func groups() throws -> [String: Int?] { Self.numbers(try list("Groups", "PrimaryGroupID")) }

    func userUUIDs() throws -> [String: String] {
        var uuids: [String: String] = [:]
        for (name, value) in try list("Users", "GeneratedUID") {
            if let value { uuids[name] = value.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "-", with: "").lowercased() }
        }
        return uuids
    }

    /// Values of one attribute; nil when the record or the key is missing. Any other
    /// dscl failure is not "absent": it fails closed.
    func readAttribute(_ kind: String, _ name: String, _ attribute: String) throws -> [String]? {
        let result = try tool(.dscl, [".", "-read", "/\(kind)/\(name)", attribute], mutating: false, check: false)
        if result.code == Self.recordNotFound { return nil }
        let stderr = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        try require(result.code == 0, "dscl . -read /\(kind)/\(name) \(attribute) failed (\(result.code)): \(stderr.prefix(300))")
        let text = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.isEmpty {
            try require(stderr.isEmpty || stderr.hasPrefix("No such key:"),
                        "unexpected dscl output for \(kind)/\(name) \(attribute): \(stderr.prefix(200))")
            return nil
        }
        let prefix = attribute + ":"
        try require(text.hasPrefix(prefix), "unexpected dscl output for \(kind)/\(name) \(attribute)")
        return text.dropFirst(prefix.count).split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" }).map(String.init)
    }

    func members(_ group: String) throws -> [String] { try readAttribute("Groups", group, "GroupMembership") ?? [] }

    /// Effective membership as the system resolves it (primary GID and nested groups).
    func isMember(_ user: String, _ group: String) throws -> Bool {
        let result = try tool(.dsmemberutil, ["checkmembership", "-U", user, "-G", group], mutating: false, check: false)
        let text = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let answers = ["user is a member of the group", "user is not a member of the group"]
        try require(result.code == 0 && answers.contains(text),
                    "dsmemberutil checkmembership \(user) \(group): unexpected answer \(text.isEmpty ? String(result.stderr.prefix(200)) : text)")
        return text == answers[0]
    }
}
