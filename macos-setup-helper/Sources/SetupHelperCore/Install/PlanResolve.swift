import Foundation

/// `resolve_plist`, `check_plist` and `resolve_identities` of
/// `scripts/macos-provider-plan.py`: the same bytes for the same inputs (golden test).
public enum PlanResolver {
    static let plistKeys: Set<String> = [
        "Label", "ProgramArguments", "UserName", "GroupName", "InitGroups", "WorkingDirectory", "Umask",
        "ProcessType", "RunAtLoad", "KeepAlive", "ThrottleInterval", "AbandonProcessGroup",
        "SoftResourceLimits", "HardResourceLimits", "StandardOutPath", "StandardErrorPath"]

    public static func payloadDestination(_ version: String) -> String { "\(Layout.versionDir(version))/vaultwarden-accessd" }

    public static func plist(_ values: PlanValues, template: String = Templates.plist) throws -> Data {
        let text = try substitute(template, [
            ("@VERSION@", values.version), ("@AGENT_GID@", String(values.agentGID)),
            ("@PROVIDER_ACCOUNT@", values.providerAccount), ("@PROVIDER_GROUP@", values.providerGroup)])
        let data = Data(text.utf8)
        guard let parsed = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw InstallError("resolved plist does not parse")
        }
        try check(parsed, values)
        return data
    }

    static func check(_ parsed: [String: Any], _ values: PlanValues) throws {
        guard let arguments = parsed["ProgramArguments"] as? [String], !arguments.isEmpty else {
            throw InstallError("plist ProgramArguments missing")
        }
        try require(arguments[0] == payloadDestination(values.version), "plist program is not the versioned provider payload")
        let gidIndex = arguments.firstIndex(of: "--agent-socket-gid")
        try require(gidIndex.map { $0 + 1 < arguments.count && arguments[$0 + 1] == String(values.agentGID) } ?? false,
                    "plist agent socket GID mismatch")
        let expected: [(String, PlistExpectation)] = [
            ("Label", .string(Layout.label)), ("UserName", .string(values.providerAccount)),
            ("GroupName", .string(values.providerGroup)), ("AbandonProcessGroup", .bool(true)),
            ("SoftResourceLimits", .coreZero), ("HardResourceLimits", .coreZero),
            ("StandardOutPath", .string("/dev/null")), ("StandardErrorPath", .string("/dev/null")),
            ("InitGroups", .bool(true))]
        for (key, expectation) in expected {
            try require(expectation.matches(parsed[key]), "plist \(key) must be \(expectation)")
        }
        try require(parsed["StandardInPath"] == nil && parsed["EnvironmentVariables"] == nil, "plist must not add stdin or environment")
        try require(parsed["UserName"] as? String != "root", "provider must not run as root")
        let unknown = Set(parsed.keys).subtracting(plistKeys).sorted()
        try require(unknown.isEmpty, "plist has keys outside the reviewed set: " + unknown.joined(separator: ", "))
        try require(Set(parsed.keys) == plistKeys,
                    "plist lacks reviewed keys: " + plistKeys.subtracting(parsed.keys).sorted().joined(separator: ", "))
    }

    enum PlistExpectation: CustomStringConvertible {
        case string(String), bool(Bool), coreZero

        func matches(_ value: Any?) -> Bool {
            switch self {
            case .string(let expected): return (value as? String) == expected
            case .bool(let expected):
                guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return false }
                return number.boolValue == expected
            case .coreZero:
                guard let limits = value as? [String: Any], limits.count == 1, let core = limits["Core"] as? NSNumber,
                      CFGetTypeID(core) != CFBooleanGetTypeID() else { return false }
                return core.intValue == 0
            }
        }

        var description: String {
            switch self {
            case .string(let text): return "'\(text)'"
            case .bool(let value): return value ? "True" : "False"
            case .coreZero: return "{'Core': 0}"
            }
        }
    }

    static func substitute(_ template: String, _ replacements: [(String, String)]) throws -> String {
        var text = template
        for (token, value) in replacements { text = text.replacingOccurrences(of: token, with: value) }
        let left = placeholders(text)
        try require(left.isEmpty, "unresolved template placeholder(s): " + left.joined(separator: ", "))
        return text
    }

    /// `@[A-Za-z0-9_]+@` matches, sorted and unique.
    static func placeholders(_ text: String) -> [String] {
        let pattern = try! NSRegularExpression(pattern: "@[A-Za-z0-9_]+@")
        let range = NSRange(text.startIndex..., in: text)
        let found = pattern.matches(in: text, range: range).compactMap { Range($0.range, in: text).map { String(text[$0]) } }
        return Array(Set(found)).sorted()
    }

    public static func identities(_ values: PlanValues, template: String = Templates.identities) throws -> Data {
        guard let document = try? JSONReader.parse(Data(template.utf8)), let pairs = document.pairs else {
            throw InstallError("identity template must be an object")
        }
        let typed: [String: JSON] = [
            "@PROVIDER_UID_AS_INTEGER@": .int(values.providerUID),
            "@PROVIDER_GENERATED_UUID_LOWERCASE_HEX_WITHOUT_DASHES@": .string(values.providerUUID),
            "@OPERATOR_UID_AS_INTEGER@": .int(values.operatorUID),
            "@OPERATOR_GENERATED_UUID_LOWERCASE_HEX_WITHOUT_DASHES@": .string(values.operatorUUID),
            "@HUMAN_GID_AS_INTEGER@": .int(values.humanGID),
            "@AGENT_GID_AS_INTEGER@": .int(values.agentGID)]
        let resolved = JSON.object(pairs.map { key, value in (key, value.string.flatMap { typed[$0] } ?? value) })
        let text = resolved.encoded(sortKeys: false) + "\n"
        let left = placeholders(text)
        try require(left.isEmpty, "unresolved template placeholder(s): " + left.joined(separator: ", "))
        let integers = ["provider_uid", "operator_uid", "human_gid", "agent_gid"]
        let strings = ["provider_uuid", "operator_uuid", "human_socket_dir", "ssh_runtime_dir"]
        try require(resolved.keys.sorted() == (integers + strings).sorted(), "identity record has unexpected fields")
        try require(integers.allSatisfy { resolved[$0]?.int != nil }, "identity UID/GID fields must be JSON integers")
        try require(strings.allSatisfy { resolved[$0]?.string != nil }, "identity UUID/path fields must be strings")
        try require(["human_socket_dir", "ssh_runtime_dir"].allSatisfy { resolved[$0]!.string!.hasPrefix(Layout.installRoot + "/") },
                    "identity runtime paths must stay under \(Layout.installRoot)")
        let data = Data(text.utf8)
        try require(data.count <= Layout.identitiesMax, "identity record exceeds the provider size limit")
        return data
    }
}

/// One directory or file of the documented layout (`plan_document`).
public struct LayoutEntry: Equatable {
    public let path: String
    public let owner: String
    public let ownerID: Int
    public let group: String
    public let groupID: Int
    public let mode: String
    public let createdBy: String

    public init(_ path: String, _ owner: (String, Int), _ group: (String, Int), _ mode: String, _ createdBy: String) {
        self.path = path
        (self.owner, self.ownerID) = owner
        (self.group, self.groupID) = group
        self.mode = mode
        self.createdBy = createdBy
    }

    /// An entry checked only for its owner, mode and kind (`inspect`).
    public static func expect(_ path: String, uid: Int, gid: Int, mode: String) -> LayoutEntry {
        LayoutEntry(path, ("", uid), ("", gid), mode, "installer")
    }
}

public struct PlanLayout {
    public let directories: [LayoutEntry]
    public let files: [LayoutEntry]

    public func file(_ path: String) -> LayoutEntry? { files.first { $0.path == path } }

    /// The directories and files of `plan_document` (paths, owners and modes only).
    public init(_ values: PlanValues) {
        let root = ("root", 0), wheel = ("wheel", 0)
        let provider = (values.providerAccount, values.providerUID)
        let providerGroup = (values.providerGroup, values.providerGID)
        let human = (values.humanGroup, values.humanGID), agent = (values.agentGroup, values.agentGID)
        let install = Layout.installRoot, versionDir = Layout.versionDir(values.version)
        directories = [
            LayoutEntry(install, root, wheel, "0755", "installer"),
            LayoutEntry("\(install)/versions", root, wheel, "0755", "installer"),
            LayoutEntry(versionDir, root, wheel, "0555", "installer"),
            LayoutEntry("\(install)/state", provider, providerGroup, "0700", "installer"),
            LayoutEntry("\(install)/run", root, wheel, "0755", "installer"),
            LayoutEntry("\(install)/run/human", provider, human, "0750", "installer"),
            LayoutEntry("\(install)/run/agent", provider, agent, "0750", "installer"),
            LayoutEntry("\(install)/run/ssh", provider, providerGroup, "0700", "installer")]
        var files = [
            LayoutEntry(Layout.daemonPlist, root, wheel, "0644", "installer"),
            LayoutEntry("\(versionDir)/\(Layout.plistName)", root, wheel, "0444", "installer"),
            LayoutEntry(Layout.identities, root, wheel, "0644", "installer"),
            LayoutEntry(Layout.receipt, root, wheel, "0644", "installer"),
            LayoutEntry(Layout.tombstones, root, wheel, "0644", "installer")]
        files += Layout.binaries.map { LayoutEntry("\(versionDir)/\($0)", root, wheel, "0555", "bundle") }
        files += Layout.stateFiles.map { LayoutEntry("\(install)/state/\($0)", provider, providerGroup, "0600", "operator") }
        self.files = files
    }
}
