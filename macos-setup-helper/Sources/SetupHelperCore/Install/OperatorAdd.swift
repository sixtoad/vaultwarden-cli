import Foundation

extension Installer {
    /// `operator.add` (§7): the caller must be the receipt's operator, by UID and
    /// GeneratedUID. Re-adds it to the human group when missing, flushes the cache and
    /// verifies the effective membership (the same steps as `apply_accounts`).
    public func operatorAdd(callerUID: Int) throws -> OperatorAddOutcome {
        var receipt = try installedReceipt()
        let values = try PlanValues.fromReceipt(receipt.inputs, version: receipt.activeVersion!)
        let users = try self.users(), uuids = try userUUIDs()
        try require(values.operatorUID == callerUID,
                    "the installation's operator is UID \(values.operatorUID), not the caller (UID \(callerUID))", .operatorMismatch)
        guard let name = Self.byID(users)[callerUID], uuids[name] == values.operatorUUID else {
            throw InstallError("the account of UID \(callerUID) is not the recorded operator (its GeneratedUID differs)", refusal: .operatorMismatch)
        }
        try require((try groups()[values.humanGroup] ?? nil) == values.humanGID,
                    "group \(values.humanGroup) is missing or has another GID; run provider.setup to repair the installation")
        let added = !(try members(values.humanGroup)).contains(name)
        if added {
            if !receipt.membershipsAdded.contains([name, values.humanGroup]) {
                receipt.membershipsAdded.append([name, values.humanGroup])
                try saveReceipt(receipt)
            }
            try tool(.dseditgroup, ["-o", "edit", "-a", name, "-t", "user", values.humanGroup], mutating: true)
        }
        try tool(.dsmemberutil, ["flushcache"], mutating: false)
        try require(try isMember(name, values.humanGroup), "\(name) is not a member of \(values.humanGroup) after creation")
        return OperatorAddOutcome(operatorName: name, group: values.humanGroup, added: added)
    }
}

public struct OperatorAddOutcome: Equatable {
    public let operatorName: String
    public let group: String
    /// The membership was missing and this call added it: the caller's current
    /// login session lacks the group until it logs out and in.
    public let added: Bool
}
