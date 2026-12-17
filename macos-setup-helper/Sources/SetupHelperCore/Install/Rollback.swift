import Foundation

public enum RollbackOutcome: Equatable {
    /// A completed rollback re-run without `--to-version`: nothing switched.
    case alreadyRolledBack(String)
    case switched(from: String, to: String)
}

/// `command_rollback` (`scripts/macos-provider-install.py:1391`): the same target
/// choice (resume an interrupted rollback, undo an interrupted upgrade, else the
/// previous version), the same checks in the same order and the same switch as an
/// upgrade. CLI only (§3.5): never an XPC verb, never offered in the wizard.
extension Installer {
    public func rollback(toVersion: String?, confirmStateCompatible: Bool, acknowledged: Bool) throws -> RollbackOutcome {
        var receipt = try installedReceipt()
        let active = receipt.activeVersion!
        let pending = receipt.switching
        // The receipt's raw `by` (Python `.get('by')`): an unmarked switch is neither kind here.
        let resuming = pending != nil && pending!.by == "rollback" && (toVersion == nil || toVersion == pending!.to)
        var interrupted: Receipt.Switch?
        let target: String
        if resuming {
            // A re-run of an interrupted rollback converges on its target; it never flips back.
            target = pending!.to
            out("Resuming the interrupted rollback to \(target)")
        } else {
            let last = receipt.lastSwitch
            if toVersion == nil, last?.by == "rollback", last?.to == active {
                // A re-run of a completed rollback is a no-op, never a flip back; --to-version switches again.
                out("Already rolled back to \(active) (from \(last?.from ?? "None")); pass --to-version to switch again")
                try startIfReady(PlanLayout(try PlanValues.fromReceipt(receipt.inputs, version: active)), active)
                return .alreadyRolledBack(active)
            }
            interrupted = pending?.by == "upgrade" ? pending : nil
            let chosen: String?
            if let interrupted {
                // An upgrade interrupted between the plist write and the receipt save leaves the receipt
                // naming the old version active while the plist may name the new one: roll back to the
                // version that upgrade left, never to an older previous_version.
                chosen = toVersion ?? interrupted.from
                out("An upgrade \(interrupted.from ?? "None") -> \(interrupted.to) was interrupted; rolling back to \(chosen ?? "None")")
            } else {
                chosen = toVersion ?? receipt.previousVersion
            }
            guard let chosen, !chosen.isEmpty else { throw InstallError("no previous version recorded; pass --to-version") }
            target = chosen
            try require(target != active || interrupted != nil, "version \(target) is already active")
        }
        guard let record = receipt.versions[target] else { throw InstallError("version \(target) was not installed by this installer") }
        let problems = try verifyVersion(target, record)
        try require(problems.isEmpty, "version \(target) failed verification; the current version stays active: " + problems.joined(separator: "; "))
        let plist = try storedPlist(target)
        try require(try checkDaemonPlist(Set(receipt.versions.values.map(\.plistSHA256))) != nil, "\(Layout.daemonPlist) is missing")
        try require(confirmStateCompatible,
                    "roll back only to a version that understands the current native profile, account UUIDs and consumed-request schema; "
                    + "consumed approvals are never reactivated. Pass --confirm-state-compatible once \(target) is confirmed compatible",
                    .invalidRequest)
        try require(acknowledged, Self.acknowledgeMessage, .invalidRequest)
        try checkInstallRoot()
        let layout = PlanLayout(try PlanValues.fromReceipt(receipt.inputs, version: target))
        let source = resuming ? pending!.from : interrupted != nil ? interrupted!.to : active
        out("Rolling back native provider \(source ?? "None") -> \(target)")
        try recordSwitch(&receipt, target, by: "rollback", source: resuming ? nil : source)
        try switchTo(&receipt, target, plist, layout)
        return .switched(from: source ?? active, to: target)
    }
}
