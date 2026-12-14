import Foundation

/// Constants of `scripts/macos-provider-plan.py` and `macos-provider-install.py`
/// (design §3.4). Every path the helper touches is one of these, under the root.
public enum Layout {
    public static let installRoot = "/Library/VaultwardenAccess"
    public static let launchDaemons = "/Library/LaunchDaemons"
    public static let label = "com.cantolla.vaultwarden-accessd"
    public static let service = "system/\(label)"
    public static let plistName = "com.cantolla.vaultwarden-accessd.plist"
    public static let identitiesName = "native-identities.json"
    public static let receiptName = "installer-receipt.json"
    public static let tombstonesName = "account-tombstones.json"
    public static let daemonPlist = "\(launchDaemons)/\(plistName)"
    public static let receipt = "\(installRoot)/\(receiptName)"
    public static let identities = "\(installRoot)/\(identitiesName)"
    public static let tombstones = "\(installRoot)/\(tombstonesName)"
    public static let secretsDir = "\(installRoot)/state/secrets"
    public static let bootstrapSecret = "\(secretsDir)/vaultwarden-accessd.bootstrap-client-secret"
    public static let companionStore = "\(installRoot)/state/companion-identities.json"
    public static let stateFiles = ["backend.json", "provider-cert.pem", "provider-key.pem", "companion-ca.pem"]
    public static let binaries = ["vaultwarden-accessd", "vw-access"]
    public static let bundleHelpers = "Contents/Helpers"
    public static let nologinShell = "/usr/bin/false"
    /// Where the pkg places the provider of its release (§3.6): a bundle-shaped
    /// directory whose `Contents/Resources/bundle.json` lists the binaries' hashes.
    public static let pkgInstallerCopy = "/usr/local/libexec/vw-provider-installer"
    public static func pkgBundle(_ version: String) -> String { "\(pkgInstallerCopy)/provider/\(version)" }
    public static func versionDir(_ version: String) -> String { "\(installRoot)/versions/\(version)" }
    public static let libexec = "\(installRoot)/libexec"
    public static let identitiesMax = 4096
    public static let maxPayloadBytes = 256 * 1024 * 1024
    public static let maxSmallBytes = 1024 * 1024
    public static let receiptSchema = 2
    public static let tombstonesSchema = 1
    public static let adminGroup = "admin"
    public static let minAdoptableGID = 500
    public static let nologinShells = ["/usr/bin/false", "/sbin/nologin", "/usr/sbin/nologin"]
    public static let teamID = "9884BZY594"
}

public enum PlanRules {
    public static let reservedNames: Set<String> = ["root", "wheel"]
    public static let wellKnownNames: Set<String> = [
        "admin", "staff", "everyone", "daemon", "nobody", "nogroup", "localaccounts", "netaccounts",
        "operator", "kmem", "sys", "tty", "certusers", "accessibility", "owner", "group", "interactusers",
        "authedusers", "consoleusers", "netusers", "dialer", "network", "utmp", "smmsp", "mail"]
    public static let idMax: UInt64 = 4_294_967_294
    static let required = ["version", "provider_account", "provider_group", "provider_uid", "provider_uuid",
                           "operator_uid", "operator_uuid", "human_gid", "agent_gid"]
    static let optional = ["provider_gid", "human_group", "agent_group", "agent_account", "agent_uid", "agent_uuid"]
    static let agentKeys = ["agent_account", "agent_uid", "agent_uuid"]

    public static func isVersion(_ text: String) -> Bool {
        let parts = text.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        let core = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard core.count == 3, core.allSatisfy({ !$0.isEmpty && $0.allSatisfy(isDigit) && ($0 == "0" || $0.first != "0") }) else {
            return false
        }
        guard parts.count == 2 else { return true }
        return parts[1].split(separator: ".", omittingEmptySubsequences: false)
            .allSatisfy { !$0.isEmpty && $0.allSatisfy { isDigit($0) || ($0.isASCII && $0.isLetter) } }
    }

    static func isDigit(_ character: Character) -> Bool { character.isASCII && character.isNumber }
    static func isHex(_ character: Character) -> Bool { character.isASCII && character.isHexDigit }

    static func isName(_ text: String) -> Bool {
        guard let first = text.first, text.count <= 32, first == "_" || ("a"..."z").contains(first) else { return false }
        return text.dropFirst().allSatisfy { ("a"..."z").contains($0) || isDigit($0) || $0 == "_" || $0 == "-" }
    }

    /// The dashed 8-4-4-4-12 form or 32 hex digits, normalized to 32 lowercase hex digits; nil otherwise.
    public static func normalizedUUID(_ text: String) -> String? {
        let plain = text.count == 36 ? text.replacingOccurrences(of: "-", with: "") : text
        if text.count == 36 {
            let groups = text.split(separator: "-", omittingEmptySubsequences: false).map(\.count)
            guard groups == [8, 4, 4, 4, 12] else { return nil }
        }
        guard plain.count == 32, plain.allSatisfy(isHex) else { return nil }
        return plain.lowercased()
    }

    /// dscl's GeneratedUID form: uppercase with dashes.
    public static func generatedUID(_ hex32: String) -> String {
        let h = Array(hex32.uppercased())
        guard h.count == 32 else { return String(h) }
        return [h[0..<8], h[8..<12], h[12..<16], h[16..<20], h[20..<32]].map { String($0) }.joined(separator: "-")
    }
}

/// What `validate_inputs` returns: the typed, checked plan inputs.
public struct PlanValues: Equatable {
    public var version: String
    public var providerAccount: String
    public var providerGroup: String
    public var providerUID: Int
    public var providerUUID: String
    public var operatorUID: Int
    public var operatorUUID: String
    public var humanGID: Int
    public var agentGID: Int
    public var providerGID: Int
    public var humanGroup: String
    public var agentGroup: String
    public var agent: Agent?

    public struct Agent: Equatable {
        public var account: String
        public var uid: Int
        public var uuid: String
    }

    /// `plan.validate_inputs`: the same keys, defaults, checks and messages.
    public static func validate(_ given: [String: String]) throws -> PlanValues {
        let allowed = Set(PlanRules.required + PlanRules.optional)
        guard Set(given.keys).isSubset(of: allowed), Set(PlanRules.required).isSubset(of: given.keys) else {
            throw InstallError("inputs must be exactly: " + PlanRules.required.sorted().joined(separator: ", ")
                               + " (optional: " + PlanRules.optional.sorted().joined(separator: ", ") + ")")
        }
        var raw = given
        raw["provider_gid"] = raw["provider_gid"] ?? raw["provider_uid"]
        raw["human_group"] = raw["human_group"] ?? "_vwhuman"
        raw["agent_group"] = raw["agent_group"] ?? "_vwagent"
        guard PlanRules.isVersion(raw["version"]!) else {
            throw InstallError("version must be MAJOR.MINOR.PATCH with an optional alphanumeric pre-release")
        }
        var values = PlanValues(
            version: raw["version"]!,
            providerAccount: try name("provider account", raw["provider_account"]!),
            providerGroup: try name("provider group", raw["provider_group"]!),
            providerUID: try id("provider UID", raw["provider_uid"]!),
            providerUUID: try uuid("provider UUID", raw["provider_uuid"]!),
            operatorUID: try id("operator UID", raw["operator_uid"]!),
            operatorUUID: try uuid("operator UUID", raw["operator_uuid"]!),
            humanGID: try id("human GID", raw["human_gid"]!),
            agentGID: try id("agent GID", raw["agent_gid"]!),
            providerGID: try id("provider GID", raw["provider_gid"]!),
            humanGroup: try name("human group", raw["human_group"]!),
            agentGroup: try name("agent group", raw["agent_group"]!),
            agent: nil)
        try require(values.providerUID != values.operatorUID, "provider and operator UIDs must differ")
        try require(values.providerUUID != values.operatorUUID, "provider and operator UUIDs must differ")
        try require(values.humanGID != values.agentGID, "human and agent GIDs must differ")
        try require(![values.humanGID, values.agentGID].contains(values.providerGID),
                    "provider GID must differ from the human and agent GIDs")
        try require(Set([values.providerGroup, values.humanGroup, values.agentGroup]).count == 3,
                    "provider, human and agent group names must differ")
        let agentGiven = PlanRules.agentKeys.filter { raw[$0] != nil }
        try require(agentGiven.isEmpty || agentGiven.count == PlanRules.agentKeys.count,
                    "the agent account needs --agent-account, --agent-uid and --agent-uuid together")
        if !agentGiven.isEmpty {
            let agent = Agent(account: try name("agent account", raw["agent_account"]!),
                              uid: try id("agent UID", raw["agent_uid"]!), uuid: try uuid("agent UUID", raw["agent_uuid"]!))
            try require(![values.providerUID, values.operatorUID].contains(agent.uid),
                        "agent UID must differ from the provider and operator UIDs")
            try require(![values.providerUUID, values.operatorUUID].contains(agent.uuid),
                        "agent UUID must differ from the provider and operator UUIDs")
            try require(![values.providerAccount, values.providerGroup, values.humanGroup].contains(agent.account),
                        "agent account name must differ from the provider account and the provider/human groups")
            values.agent = agent
        }
        return values
    }

    static func id(_ label: String, _ text: String) throws -> Int {
        guard (1...10).contains(text.count), text.allSatisfy(PlanRules.isDigit), text.first != "0" else {
            throw InstallError("\(label) must be a decimal integer without sign or leading zeros")
        }
        guard let number = UInt64(text), number >= 1, number <= PlanRules.idMax else {
            throw InstallError("\(label) must be between 1 and \(PlanRules.idMax)")
        }
        return Int(number)
    }

    static func uuid(_ label: String, _ text: String) throws -> String {
        guard let value = PlanRules.normalizedUUID(text) else {
            throw InstallError("\(label) must be a GeneratedUID: 32 hexadecimal digits, optionally in the dashed 8-4-4-4-12 form")
        }
        try require(value != String(repeating: "0", count: 32), "\(label) must not be the null UUID")
        return value
    }

    static func name(_ label: String, _ text: String) throws -> String {
        try require(PlanRules.isName(text), "\(label) must be a short account/group name ([a-z_][a-z0-9_-]{0,31})")
        try require(!PlanRules.reservedNames.contains(text) && !PlanRules.wellKnownNames.contains(text),
                    "\(label) must not be the system name \(text)")
        return text
    }

    /// The receipt's `inputs` (plan.json `inputs` without `version`): every typed value,
    /// IDs as integers, in sorted key order.
    public var identityInputs: JSON {
        var pairs: [(String, JSON)] = [
            ("agent_gid", .int(agentGID)), ("agent_group", .string(agentGroup)),
            ("human_gid", .int(humanGID)), ("human_group", .string(humanGroup)),
            ("operator_uid", .int(operatorUID)), ("operator_uuid", .string(operatorUUID)),
            ("provider_account", .string(providerAccount)), ("provider_gid", .int(providerGID)),
            ("provider_group", .string(providerGroup)), ("provider_uid", .int(providerUID)),
            ("provider_uuid", .string(providerUUID))]
        if let agent {
            pairs += [("agent_account", .string(agent.account)), ("agent_uid", .int(agent.uid)), ("agent_uuid", .string(agent.uuid))]
        }
        return .object(pairs.sorted { $0.0 < $1.0 })
    }

    /// `receipt_values`: the receipt inputs (strings or integers) with another version.
    public static func fromReceipt(_ inputs: JSON, version: String) throws -> PlanValues {
        guard let pairs = inputs.pairs else { throw InstallError("receipt inputs must be an object") }
        var raw: [String: String] = ["version": version]
        for (key, value) in pairs {
            switch value {
            case .string(let text): raw[key] = text
            case .int(let number): raw[key] = String(number)
            default: throw InstallError("inputs must map names to strings or integers")
            }
        }
        return try validate(raw)
    }
}

/// A refusal of the installer logic, with the message the Python installer prints.
public struct InstallError: Error, Equatable, CustomStringConvertible {
    public let message: String
    /// The wire class (§8) when the reason has one; `internal` otherwise.
    public let refusal: Refusal
    public init(_ message: String, refusal: Refusal = .internal) {
        self.message = message
        self.refusal = refusal
    }
    public var description: String { message }
}

func require(_ condition: Bool, _ message: @autoclosure () -> String, _ refusal: Refusal = .internal) throws {
    if !condition { throw InstallError(message(), refusal: refusal) }
}
