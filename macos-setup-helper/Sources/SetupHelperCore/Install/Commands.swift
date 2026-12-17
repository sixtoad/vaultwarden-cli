import Foundation

/// The resolved outputs of one set of plan values: what `load_plan` proves a
/// reviewed plan directory equal to. In the helper there is no plan directory; the
/// values come from `PlanChoice` or the receipt, and the outputs from the
/// templates compiled into the signed helper (§3.4: "the reviewed artifact is the
/// signed pkg itself").
public struct ResolvedPlan {
    public let values: PlanValues
    public let plist: Data
    public let identities: Data
    public let layout: PlanLayout

    public init(_ values: PlanValues) throws {
        self.values = values
        plist = try PlanResolver.plist(values)
        identities = try PlanResolver.identities(values)
        layout = PlanLayout(values)
    }
}

extension Installer {
    /// None when absent; the bytes when they hash to an allowed plist; refusal otherwise.
    func checkDaemonPlist(_ allowed: Set<String>) throws -> Data? {
        let path = try fs(Layout.daemonPlist)
        try checkAncestors(Layout.daemonPlist)
        guard lstatInfo(path) != nil else { return nil }
        try require(isRegularFile(path), "\(Layout.daemonPlist) is not a regular file")
        let data = try readSmall(path)
        try require(allowed.contains(sha256(data)),
                    "\(Layout.daemonPlist) exists and was not written by this installer for a recorded version; refusing to replace it")
        return data
    }

    func installedReceipt() throws -> Receipt {
        guard let receipt = try readReceipt(), receipt.status == "installed", receipt.activeVersion != nil else {
            throw InstallError("no installation recorded by this installer", refusal: .notInstalled)
        }
        return receipt
    }

    /// `command_install` with `--no-start` (`provider.setup`, §7: the service stays
    /// disabled). `adopt` is always false in the helper.
    public func setup(_ plan: ResolvedPlan, bundle: ProviderBundle, policy: SignaturePolicy, adopt: Bool = false) throws -> SetupOutcome {
        let values = plan.values
        try require(bundle.version == values.version, "bundle provider version '\(bundle.version)' differs from '\(values.version)'")
        try require(isDirectory(try fs(Layout.launchDaemons)), "\(Layout.launchDaemons) does not exist")
        var receipt: Receipt
        if let existing = try readReceipt() {
            try require(existing.inputs == values.identityInputs,
                        "installed identity (accounts, IDs, groups) differs from this plan; identity changes are not supported", .exists)
            try require(existing.activeVersion == nil || existing.activeVersion == values.version,
                        "version \(existing.activeVersion ?? "") is installed; use upgrade", .exists)
            receipt = existing
        } else {
            receipt = Receipt(values: values, identities: plan.identities)
        }
        let actions = try accountActions(values, &receipt, adopt: adopt, tombstones: try readTombstones())
        let identitiesPath = try fs(Layout.identities)
        if lstatInfo(identitiesPath) != nil {
            try require(try readSmall(identitiesPath) == plan.identities, "\(Layout.identities) exists and differs from the plan")
        }
        let existingPlist = try checkDaemonPlist([sha256(plan.plist)])
        for entry in plan.layout.directories {
            let problems = try inspect(entry, .dir) ?? []
            try require(problems.isEmpty, "existing directory differs from the plan; refusing to change it: " + problems.joined(separator: "; "))
        }
        out("Installing native provider \(values.version) (label \(Layout.label)) under \(root.isEmpty ? "/" : root)")
        let membershipsBefore = try members(values.humanGroup)
        try ensureDir(plan.layout.directories[0])
        if lstatInfo(try fs(Layout.receipt)) == nil { try saveReceipt(receipt) }
        try applyAccounts(values, actions, &receipt)
        for entry in plan.layout.directories.dropFirst() where entry.path != Layout.versionDir(values.version) {
            try ensureDir(entry)
        }
        try installVersion(bundle, plist: plan.plist, policy: policy)
        if lstatInfo(identitiesPath) == nil { try writeFile(Layout.identities, plan.identities, uid: 0, gid: 0, mode: 0o644) }
        let record = Receipt.VersionRecord(binaries: bundle.hashes, plistSHA256: sha256(plan.plist), signature: policy.json)
        if receipt.versions[values.version] != record || receipt.activeVersion != values.version || receipt.status != "installed" {
            receipt.versions[values.version] = record
            receipt.activeVersion = values.version
            receipt.status = "installed"
            try saveReceipt(receipt)
        }
        let credentials = credentialStatus(plan.layout)
        let info = try serviceInfo()
        if existingPlist == nil {
            try closeAdmission()
            try writeFile(Layout.daemonPlist, plan.plist, uid: 0, gid: 0, mode: 0o644)
        }
        if info != nil {
            out("  \(Layout.service) is loaded; leaving it running")
        } else {
            out("  service not started: --no-start")
            if existingPlist != nil { try closeAdmission() }
        }
        for problem in credentials.problems { out("  credential: \(problem)") }
        let added = !membershipsBefore.contains(actions.operator)
        return SetupOutcome(operatorName: actions.operator, values: values, credentialsComplete: credentials.complete,
                            reloginRequired: added)
    }

    public func stopService() throws {
        _ = try installedReceipt()
        out("Stopping the native provider: admission closed (launchctl disable); consumers are never signalled")
        try closeAdmission()
        try stop()
    }

    public func startService() throws {
        let receipt = try installedReceipt()
        let active = receipt.activeVersion!
        let problems = try verifyVersion(active, receipt.versions[active]!)
        try require(problems.isEmpty, "active version \(active) failed verification: " + problems.joined(separator: "; "))
        try require(try checkDaemonPlist([receipt.versions[active]!.plistSHA256]) != nil, "\(Layout.daemonPlist) is missing")
        let layout = PlanLayout(try PlanValues.fromReceipt(receipt.inputs, version: active))
        let credentials = credentialStatus(layout)
        try require(credentials.complete, "credentials incomplete: " + credentials.problems.joined(separator: "; "), .credentialsIncomplete)
        var updated = receipt
        try startIfReady(layout, active)
        try finishSwitch(&updated)
    }

    func startIfReady(_ layout: PlanLayout, _ target: String, stopped: Bool = false) throws {
        let credentials = credentialStatus(layout)
        guard credentials.complete else {
            out("  service left disabled: credentials incomplete (\(credentials.problems.joined(separator: "; ")))")
            return
        }
        let info = stopped ? nil : try serviceInfo()
        if let info, info["state"] == "running" {
            out("  \(Layout.service) is running, pid \(info["pid"] ?? "unknown")")
            return
        }
        if info != nil { try stop() }
        try start()
        out("  provider \(target) started; it starts locked: unlock with a fresh password approval")
    }

    /// Close admission, bootout, switch, bootstrap locked; the `switching` marker stays
    /// until the service is verified running or deliberately left stopped.
    func switchTo(_ receipt: inout Receipt, _ target: String, _ plist: Data, _ layout: PlanLayout) throws {
        let daemon = try fs(Layout.daemonPlist)
        let current = lstatInfo(daemon) != nil ? try readSmall(daemon) : nil
        if receipt.activeVersion == target && current == plist {
            try startIfReady(layout, target)
        } else {
            try closeAdmission()
            try stop()
            try writeFile(Layout.daemonPlist, plist, uid: 0, gid: 0, mode: 0o644, replace: true)
            if receipt.activeVersion != target {
                (receipt.previousVersion, receipt.activeVersion) = (receipt.activeVersion, target)
                try saveReceipt(receipt)
            }
            try startIfReady(layout, target, stopped: true)
        }
        try finishSwitch(&receipt)
    }

    func finishSwitch(_ receipt: inout Receipt) throws {
        if let pending = receipt.switching, pending.to == receipt.activeVersion {
            receipt.lastSwitch = pending
            receipt.switching = nil
            try saveReceipt(receipt)
        }
    }

    func recordSwitch(_ receipt: inout Receipt, _ target: String, by: String, source: String? = nil) throws {
        if let pending = receipt.switching, pending.to == target { return }
        receipt.switching = Receipt.Switch(from: source ?? receipt.activeVersion, to: target, by: by)
        try saveReceipt(receipt)
    }

    /// `command_upgrade` without `--acknowledge-active-work` (Q4 (a): the pkg's ReadMe
    /// says that upgrading stops the service). The plan is the receipt's identity at
    /// the bundle's version.
    public func upgrade(bundle: ProviderBundle, policy: SignaturePolicy) throws -> UpgradeOutcome {
        var receipt = try installedReceipt()
        let active = receipt.activeVersion!
        let plan = try ResolvedPlan(try PlanValues.fromReceipt(receipt.inputs, version: bundle.version))
        try require(receipt.inputs == plan.values.identityInputs, "installed identity differs from this plan; identity changes are not supported")
        let current = try checkDaemonPlist(Set(receipt.versions.values.map(\.plistSHA256)))
        try require(current != nil, "\(Layout.daemonPlist) is missing")
        if bundle.version == active {
            try require(current == plan.plist, "version \(active) is active but \(Layout.daemonPlist) names another version")
            out("Version \(active) is already active")
            try startIfReady(plan.layout, active)
            try finishSwitch(&receipt)
            return .alreadyActive(active)
        }
        out("Upgrading native provider \(active) -> \(bundle.version)")
        try installVersion(bundle, plist: plan.plist, policy: policy)
        let record = Receipt.VersionRecord(binaries: bundle.hashes, plistSHA256: sha256(plan.plist), signature: policy.json)
        if receipt.versions[bundle.version] != record {
            receipt.versions[bundle.version] = record
            try saveReceipt(receipt)
        }
        try recordSwitch(&receipt, bundle.version, by: "upgrade")
        try switchTo(&receipt, bundle.version, plan.plist, plan.layout)
        return .switched(from: active, to: bundle.version)
    }
}

public struct SetupOutcome: Equatable {
    public let operatorName: String
    public let values: PlanValues
    public let credentialsComplete: Bool
    /// The operator was added to the human group by this run: its current login
    /// session does not have the group until it logs out and in.
    public let reloginRequired: Bool
}

public enum UpgradeOutcome: Equatable {
    case alreadyActive(String)
    case switched(from: String, to: String)
}
