import Foundation

/// The four Authorization rights (§6.2). Each is `class user, group admin,
/// shared false`; only the timeout and the prompt text differ.
public enum Right: String, CaseIterable, Sendable {
    case provision = "com.cantolla.vaultwarden-access.setup.provision"
    case credentials = "com.cantolla.vaultwarden-access.setup.credentials"
    case service = "com.cantolla.vaultwarden-access.setup.service"
    case disruptive = "com.cantolla.vaultwarden-access.setup.disruptive"

    public var definition: RightDefinition {
        switch self {
        case .provision:
            return RightDefinition(timeout: 300, prompt: "Vaultwarden Access wants to create its service accounts.")
        case .credentials:
            return RightDefinition(timeout: 300, prompt: "Vaultwarden Access wants to install its keys and credentials.")
        case .service:
            return RightDefinition(timeout: 300, prompt: "Vaultwarden Access wants to start its service.")
        case .disruptive:
            return RightDefinition(
                timeout: 0, prompt: "Vaultwarden Access wants to stop its service, replace its keys or grant device management.")
        }
    }
}

/// The part of an authorization database rule the helper owns and checks.
public struct RightDefinition: Equatable, Sendable {
    public var ruleClass = "user"
    public var group = "admin"
    public var shared = false
    public var timeout: Int
    public var prompt: String

    public init(timeout: Int, prompt: String) {
        self.timeout = timeout
        self.prompt = prompt
    }

    /// The rule dictionary given to `AuthorizationRightSet`. The prompt is passed
    /// separately, as its `descriptionKey`, and comes back under `default-prompt`.
    public var rule: [String: Any] {
        ["class": ruleClass, "group": group, "shared": shared, "timeout": timeout]
    }

    /// Reads back what `AuthorizationRightGet` returns; nil when a key the helper
    /// owns is missing or has another type. Extra keys (created, version, ...) are ignored.
    public init?(database: [String: Any]) {
        guard let ruleClass = database["class"] as? String,
              let group = database["group"] as? String,
              let shared = database["shared"] as? Bool,
              let timeout = database["timeout"] as? Int,
              let prompts = database["default-prompt"] as? [String: Any],
              let prompt = prompts[""] as? String else { return nil }
        self.init(timeout: timeout, prompt: prompt)
        self.ruleClass = ruleClass
        self.group = group
        self.shared = shared
    }
}

/// The system's authorization database, as far as the helper uses it.
public protocol RightsDatabase {
    /// The stored definition, nil when the right does not exist.
    func read(_ name: String) throws -> [String: Any]?
    /// Creates or replaces the right (root only).
    func write(_ name: String, rule: [String: Any], prompt: String) throws
}

public enum Rights {
    /// postinstall (`--pkg-postinstall`): registers every right with its built-in definition.
    public static func register(in database: RightsDatabase) throws {
        for right in Right.allCases {
            let definition = right.definition
            try database.write(right.rawValue, rule: definition.rule, prompt: definition.prompt)
        }
    }

    /// Helper start: the rights whose stored definition is missing or differs from
    /// the built-in one. Any of them makes every guarded verb refuse `rights_tampered`.
    public static func tampered(in database: RightsDatabase) -> [Right] {
        Right.allCases.filter { right in
            guard let stored = try? database.read(right.rawValue),
                  let found = RightDefinition(database: stored) else { return true }
            return found != right.definition
        }
    }
}
