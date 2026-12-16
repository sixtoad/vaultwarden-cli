import Foundation

/// Who may call the helper (§5.1).
public enum CallerRequirement {
    public static let teamID = "9884BZY594"
    public static let companionIdentifier = "dev.vaultwarden.companionSlice"
    /// The oldest companion the helper serves (§10.4). P5 raises it to the first
    /// companion that ships the wizard: 0.2.0 (design §3.10 D3).
    public static let minimumCompanionVersion = "0.2.0"

    /// Developer ID of the team plus the companion's identifier. The system checks it
    /// on the audit token before the connection resumes, and the helper again per message.
    public static let text =
        "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
        + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        + " and certificate leaf[subject.OU] = \"\(teamID)\""
        + " and identifier \"\(companionIdentifier)\""
}

/// What the platform says about the peer of one message, read from its audit
/// token (never its PID). Produced by a `CallerVerifier`.
public struct CallerFacts: Equatable, Sendable {
    /// `SecCodeCheckValidity(kSecCSStrictValidate)` against `CallerRequirement.text` passed.
    public var satisfiesRequirement: Bool
    public var teamID: String?
    public var identifier: String?
    /// `CFBundleShortVersionString` from the caller's signed Info.plist.
    public var shortVersion: String?
    /// `audit_token_to_euid`.
    public var effectiveUID: UInt32
    /// The caller's audit session has graphic access, is not remote, and belongs to
    /// the console user.
    public var inConsoleSession: Bool
    /// SHA-256 of the caller's cdhash, for the log only.
    public var cdhashDigest: String

    public init(satisfiesRequirement: Bool, teamID: String?, identifier: String?, shortVersion: String?,
                effectiveUID: UInt32, inConsoleSession: Bool, cdhashDigest: String) {
        self.satisfiesRequirement = satisfiesRequirement
        self.teamID = teamID
        self.identifier = identifier
        self.shortVersion = shortVersion
        self.effectiveUID = effectiveUID
        self.inConsoleSession = inConsoleSession
        self.cdhashDigest = cdhashDigest
    }
}

/// A verified caller. `uid` is the operator of D2: it comes only from the audit token.
public struct Caller: Equatable, Sendable {
    public let uid: UInt32
    public let version: String
    public let cdhashDigest: String
}

/// Reads the facts of the current message's peer. Throws when they cannot be read,
/// which the policy treats as a refusal.
public protocol CallerVerifier {
    func facts() throws -> CallerFacts
}

public enum CallerPolicy {
    /// Accepts or refuses one message's caller. Every check must pass; the
    /// identity fields are re-checked even though the requirement names them.
    public static func evaluate(_ facts: CallerFacts) -> Result<Caller, Refusal> {
        guard facts.satisfiesRequirement,
              facts.teamID == CallerRequirement.teamID,
              facts.identifier == CallerRequirement.companionIdentifier else { return .failure(.callerRefused) }
        guard let version = facts.shortVersion.flatMap(SemanticVersion.init) else { return .failure(.companionTooOld) }
        guard let floor = SemanticVersion(CallerRequirement.minimumCompanionVersion), !(version < floor) else {
            return .failure(.companionTooOld)
        }
        guard facts.inConsoleSession else { return .failure(.callerRefused) }
        return .success(Caller(uid: facts.effectiveUID, version: facts.shortVersion!, cdhashDigest: facts.cdhashDigest))
    }

    public static func evaluate(_ verifier: CallerVerifier) -> Result<Caller, Refusal> {
        guard let facts = try? verifier.facts() else { return .failure(.callerRefused) }
        return evaluate(facts)
    }
}
