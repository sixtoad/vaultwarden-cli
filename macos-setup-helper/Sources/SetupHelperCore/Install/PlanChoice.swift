import Foundation
import Security

/// `Plan.choose()` (design §3.4, §3.3): the identity the helper picks once, for an
/// install that has no receipt. The operator is the verified caller (an XPC audit
/// token, or `SUDO_UID` in CLI mode); the caller never names an account or an ID.
public enum PlanChoice {
    public static let providerAccount = "_vwaccess"
    public static let providerGroup = "_vwaccess"
    public static let humanGroup = "_vwhuman"
    public static let agentGroup = "_vwagent"
    /// The range macOS leaves to daemons that are not Apple's (below 500, above Apple's own).
    public static let idRange = 400...499

    /// 16 random bytes as 32 lowercase hex digits.
    public typealias RandomUUID = () throws -> String

    public static func secureRandomUUID() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw InstallError("SecRandomCopyBytes failed")
        }
        // RFC 4122 version 4 layout, as uuidgen prints it.
        bytes[6] = (bytes[6] & 0x0F) | 0x40
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// The provider UID (= its primary GID) is the lowest number in 400-499 free as a
    /// UID and as a GID; the human and agent GIDs are the next free GIDs. The
    /// provider's GeneratedUID is fresh, used by no account and in no tombstone.
    static func choose(version: String, operatorUID: Int, users: [String: Int?], groups: [String: Int?],
                       uuids: [String: String], tombstones: [Tombstone], random: RandomUUID) throws -> PlanValues {
        let usedUIDs = Set(users.values.compactMap { $0 }), usedGIDs = Set(groups.values.compactMap { $0 })
        guard let operatorName = Installer.byID(users)[operatorUID], let operatorUUID = uuids[operatorName] else {
            throw InstallError("operator UID \(operatorUID) has no account", refusal: .operatorMismatch)
        }
        guard let provider = idRange.first(where: { !usedUIDs.contains($0) && !usedGIDs.contains($0) }) else {
            throw InstallError("no free UID and GID in \(idRange.lowerBound)-\(idRange.upperBound) for the provider account")
        }
        let free = idRange.filter { !usedGIDs.contains($0) && $0 != provider }
        guard free.count >= 2 else {
            throw InstallError("no two free GIDs in \(idRange.lowerBound)-\(idRange.upperBound) for the human and agent groups")
        }
        let taken = Set(uuids.values).union(tombstones.map(\.uuid)).union([operatorUUID])
        var providerUUID: String?
        for _ in 0..<8 {
            let candidate = try random()
            if !taken.contains(candidate) { providerUUID = candidate; break }
        }
        guard let providerUUID else { throw InstallError("could not draw a GeneratedUID that no account or tombstone uses") }
        return try PlanValues.validate([
            "version": version, "provider_account": providerAccount, "provider_group": providerGroup,
            "provider_uid": String(provider), "provider_uuid": providerUUID, "operator_uid": String(operatorUID),
            "operator_uuid": operatorUUID, "human_gid": String(free[0]), "agent_gid": String(free[1]),
            "human_group": humanGroup, "agent_group": agentGroup])
    }
}

extension Installer {
    /// The plan of `provider.setup`: a receipt's identity when one exists (re-run =
    /// repair; the caller must be its operator), else a fresh choice.
    public func setupPlan(version: String, operatorUID: Int, random: PlanChoice.RandomUUID = PlanChoice.secureRandomUUID) throws -> ResolvedPlan {
        // A receipt fixes the identity, also an uninstalled one (it kept the accounts it
        // created, which are then found again rather than refused as foreign).
        if let receipt = try readReceipt() {
            let values = try PlanValues.fromReceipt(receipt.inputs, version: version)
            try require(values.operatorUID == operatorUID,
                        "the installation's operator is UID \(values.operatorUID), not the caller (UID \(operatorUID)); "
                        + "a second operator is an identity change, which is not supported", .operatorMismatch)
            return try ResolvedPlan(values)
        }
        let values = try PlanChoice.choose(version: version, operatorUID: operatorUID, users: try users(), groups: try groups(),
                                           uuids: try userUUIDs(), tombstones: try readTombstones(), random: random)
        return try ResolvedPlan(values)
    }
}
