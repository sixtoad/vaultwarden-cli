import Foundation

/// Receipt schema 2 (`scripts/macos-provider-install.py:1196-1201`), read and written
/// as the Python installer does, so an install made by either is managed by both.
/// Unknown keys are kept, so a receipt is never narrowed by a rewrite.
public struct Receipt: Equatable {
    public struct Accounts: Equatable {
        public var users: [String] = []
        public var groups: [String] = []
        var json: JSON { .object([("groups", .strings(groups)), ("users", .strings(users))]) }
    }

    public struct VersionRecord: Equatable {
        public var binaries: [String: String]
        public var plistSHA256: String
        public var signature: JSON
        var extra: [(String, JSON)] = []

        public static func == (a: VersionRecord, b: VersionRecord) -> Bool {
            a.binaries == b.binaries && a.plistSHA256 == b.plistSHA256 && a.signature == b.signature
                && JSON.object(a.extra) == JSON.object(b.extra)
        }

        var json: JSON {
            .object([("binaries", .object(binaries.map { ($0.key, .string($0.value)) })),
                     ("plist_sha256", .string(plistSHA256)), ("signature", signature)] + extra)
        }
    }

    public struct Switch: Equatable {
        public var from: String?
        public var to: String
        /// Absent in a receipt means `upgrade` (the Python `.get('by', 'upgrade')`).
        public var by: String?
        public var kind: String { by ?? "upgrade" }

        var json: JSON {
            .object([("from", from.map(JSON.string) ?? .null), ("to", .string(to))] + (by.map { [("by", JSON.string($0))] } ?? []))
        }
    }

    public var inputs: JSON
    public var status: String
    public var identitiesSHA256: String
    public var created = Accounts()
    public var creating: Accounts?
    public var adopted = Accounts()
    public var membershipsAdded: [[String]] = []
    public var versions: [String: VersionRecord] = [:]
    public var activeVersion: String?
    public var previousVersion: String?
    public var switching: Switch?
    public var lastSwitch: Switch?
    var extra: [(String, JSON)] = []

    public static func == (a: Receipt, b: Receipt) -> Bool { a.json == b.json }

    /// `new_receipt`.
    public init(values: PlanValues, identities: Data) {
        inputs = values.identityInputs
        status = "installed"
        identitiesSHA256 = sha256(identities)
        creating = Accounts()
    }

    /// `receipt_accounts`: the Python installer adds `creating` before any account work.
    mutating func ensureCreating() {
        if creating == nil { creating = Accounts() }
    }

    var json: JSON {
        var pairs: [(String, JSON)] = [
            ("schema", .int(Layout.receiptSchema)), ("label", .string(Layout.label)), ("inputs", inputs),
            ("status", .string(status)), ("identities_sha256", .string(identitiesSHA256)), ("created", created.json),
            ("adopted", adopted.json), ("memberships_added", .array(membershipsAdded.map(JSON.strings))),
            ("versions", .object(versions.map { ($0.key, $0.value.json) })),
            ("active_version", activeVersion.map(JSON.string) ?? .null),
            ("previous_version", previousVersion.map(JSON.string) ?? .null)]
        if let creating { pairs.append(("creating", creating.json)) }
        if let switching { pairs.append(("switching", switching.json)) }
        if let lastSwitch { pairs.append(("last_switch", lastSwitch.json)) }
        return .object(pairs + extra)
    }

    /// `encode`: `json.dumps(document, indent=2, sort_keys=True) + '\n'`.
    public var encoded: Data { Data((json.encoded(sortKeys: true) + "\n").utf8) }

    /// Parses and checks a receipt as `read_json` + `receipt_problem` do; the message
    /// names the first problem.
    public static func decode(_ data: Data) throws -> Receipt {
        guard let document = try? JSONReader.parse(data) else { throw InstallError("installer receipt unreadable: not JSON") }
        try require(document.pairs != nil && document["schema"] == .int(Layout.receiptSchema) && document["label"] == .string(Layout.label),
                    "installer receipt has an unknown schema")
        do {
            return try Receipt(checking: document)
        } catch let error as InstallError {
            throw InstallError("installer receipt is malformed (\(error.message)); inspect \(Layout.receipt) before re-running")
        }
    }

    private init(checking document: JSON) throws {
        func field(_ key: String, _ kind: String, _ test: (JSON) -> Bool) throws -> JSON {
            guard let value = document[key], test(value) else { throw InstallError("\(key) must be a \(kind)") }
            return value
        }
        inputs = try field("inputs", "dict") { $0.pairs != nil }
        status = try field("status", "str") { $0.string != nil }.string!
        identitiesSHA256 = try field("identities_sha256", "str") { $0.string != nil }.string!
        let created = try field("created", "dict") { $0.pairs != nil }
        let adopted = try field("adopted", "dict") { $0.pairs != nil }
        let memberships = try field("memberships_added", "list") { $0.array != nil }
        let versions = try field("versions", "dict") { $0.pairs != nil }
        try require(["installed", "uninstalled"].contains(status), "status must be installed or uninstalled")
        try require(inputs.pairs!.allSatisfy { if case .string = $0.1 { return true }; if case .int = $0.1 { return true }; return false },
                    "inputs must map names to strings or integers")
        self.created = try Self.accounts(created, "created")
        self.adopted = try Self.accounts(adopted, "adopted")
        if let creating = document["creating"] { self.creating = try Self.accounts(creating, "creating") }
        membershipsAdded = try memberships.array!.map { pair in
            guard let items = pair.array, items.count == 2, let strings = Self.strings(pair) else {
                throw InstallError("memberships_added must be [user, group] pairs")
            }
            _ = items
            return strings
        }
        for (name, record) in versions.pairs! { self.versions[name] = try Self.version(name, record) }
        for key in ["active_version", "previous_version"] {
            if let value = document[key], value != .null, value.string == nil { throw InstallError("\(key) must be a version or null") }
        }
        activeVersion = document["active_version"]?.string
        previousVersion = document["previous_version"]?.string
        if status == "installed", let active = activeVersion, self.versions[active] == nil {
            throw InstallError("active_version is not a recorded version")
        }
        for key in ["switching", "last_switch"] {
            guard let pending = document[key] else { continue }
            let keys = Set(pending.keys)
            guard pending.pairs != nil, keys.isSuperset(of: ["from", "to"]), keys.isSubset(of: ["from", "to", "by"]),
                  pending["from"] == .null || pending["from"]?.string != nil, let to = pending["to"]?.string,
                  pending["by"] == nil || ["upgrade", "rollback"].contains(pending["by"]?.string ?? "") else {
                throw InstallError("\(key) must record from, to and by")
            }
            let value = Switch(from: pending["from"]?.string, to: to, by: pending["by"]?.string)
            if key == "switching" { switching = value } else { lastSwitch = value }
        }
        if let switching, self.versions[switching.to] == nil { throw InstallError("switching must name a recorded target version") }
        let known: Set<String> = ["schema", "label", "inputs", "status", "identities_sha256", "created", "creating", "adopted",
                                  "memberships_added", "versions", "active_version", "previous_version", "switching", "last_switch"]
        extra = document.pairs!.filter { !known.contains($0.0) }
    }

    static func strings(_ value: JSON) -> [String]? {
        guard let items = value.array else { return nil }
        let strings = items.compactMap(\.string)
        return strings.count == items.count ? strings : nil
    }

    static func accounts(_ value: JSON, _ key: String) throws -> Accounts {
        guard Set(value.keys) == ["users", "groups"], value.keys.count == 2,
              let users = value["users"].flatMap(strings), let groups = value["groups"].flatMap(strings) else {
            throw InstallError("\(key) must hold users and groups name lists")
        }
        return Accounts(users: users, groups: groups)
    }

    static func version(_ name: String, _ record: JSON) throws -> VersionRecord {
        guard record.pairs != nil, Set(record.keys).isSuperset(of: ["binaries", "plist_sha256", "signature"]) else {
            throw InstallError("version \(name) must record binaries, plist_sha256 and signature")
        }
        let binaries = record["binaries"]!
        guard let pairs = binaries.pairs, Set(pairs.map(\.0)) == Set(Layout.binaries), pairs.count == Layout.binaries.count,
              pairs.allSatisfy({ $0.1.string.map(isSHA256) ?? false }) else {
            throw InstallError("version \(name) binaries must map \(Layout.binaries.joined(separator: ", ")) to sha256 digests")
        }
        guard let plist = record["plist_sha256"]?.string, isSHA256(plist) else {
            throw InstallError("version \(name) plist_sha256 must be a sha256 digest")
        }
        let signature = record["signature"]!
        try require(SignaturePolicy(json: signature) != nil,
                    "a version signature must be null, {\"development\": true} or {\"team_id\": TEAMID}")
        return VersionRecord(binaries: Dictionary(uniqueKeysWithValues: pairs.map { ($0.0, $0.1.string!) }), plistSHA256: plist,
                             signature: signature,
                             extra: record.pairs!.filter { !["binaries", "plist_sha256", "signature"].contains($0.0) })
    }
}

/// A version's recorded signature policy: nil (none chosen), development, or a team.
public enum SignaturePolicy: Equatable {
    case none, development, team(String)

    init?(json: JSON) {
        if json == .null { self = .none; return }
        if json == .object([("development", .bool(true))]) { self = .development; return }
        if json.keys == ["team_id"], let team = json["team_id"]?.string, isTeamID(team) { self = .team(team); return }
        return nil
    }

    public var json: JSON {
        switch self {
        case .none: return .null
        case .development: return .object([("development", .bool(true))])
        case .team(let team): return .object([("team_id", .string(team))])
        }
    }
}

func isSHA256(_ text: String) -> Bool { text.count == 64 && text.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) } }
func isTeamID(_ text: String) -> Bool { text.count == 10 && text.allSatisfy { ("A"..."Z").contains($0) || ("0"..."9").contains($0) } }

/// `account-tombstones.json`: accounts this installer removed, so a GeneratedUID is never reused.
public struct Tombstone: Equatable {
    public var name: String
    public var uid: Int
    public var uuid: String

    static func decode(_ data: Data) throws -> [Tombstone] {
        guard let document = try? JSONReader.parse(data) else { throw InstallError("account tombstones unreadable: not JSON") }
        try require(document.pairs != nil && document["schema"] == .int(Layout.tombstonesSchema) && document["label"] == .string(Layout.label),
                    "account tombstones has an unknown schema")
        guard let removed = document["removed"]?.array else {
            throw InstallError("account tombstones are malformed (removed must be a list); inspect \(Layout.tombstones) before re-running")
        }
        return try removed.map { entry in
            guard Set(entry.keys) == ["name", "uid", "uuid"], entry.keys.count == 3, let name = entry["name"]?.string,
                  let uid = entry["uid"]?.int, let uuid = entry["uuid"]?.string, uuid.count == 32,
                  PlanRules.normalizedUUID(uuid) == uuid else {
                throw InstallError("account tombstones are malformed (each removed account must record name, numeric uid and a 32-hex uuid); "
                                   + "inspect \(Layout.tombstones) before re-running")
            }
            return Tombstone(name: name, uid: uid, uuid: uuid)
        }
    }
}

extension Installer {
    func readReceipt() throws -> Receipt? {
        let path = try fs(Layout.receipt)
        try checkAncestors(Layout.receipt)
        guard lstatInfo(path) != nil else { return nil }
        let data: Data
        do { data = try readSmall(path) } catch { throw InstallError("installer receipt unreadable: \(error)") }
        return try Receipt.decode(data)
    }

    /// Written before (and after) each mutation it records; skipped when unchanged.
    func saveReceipt(_ receipt: Receipt) throws {
        let data = receipt.encoded
        let path = try fs(Layout.receipt)
        if isRegularFile(path), (try? readSmall(path)) == data { return }
        try writeFile(Layout.receipt, data, uid: 0, gid: 0, mode: 0o644, replace: true)
    }

    func readTombstones() throws -> [Tombstone] {
        let path = try fs(Layout.tombstones)
        try checkAncestors(Layout.tombstones)
        guard lstatInfo(path) != nil else { return [] }
        let data: Data
        do { data = try readSmall(path) } catch { throw InstallError("account tombstones unreadable: \(error)") }
        return try Tombstone.decode(data)
    }
}
