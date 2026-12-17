import Foundation

/// What `uninstall` did. `retained` lists what was kept because this installer did
/// not write it, or because it changed; the removal is then incomplete (exit 3).
public enum UninstallOutcome: Equatable {
    /// No receipt, but tombstones: the accounts were removed by an earlier run.
    case nothingInstalled
    case removed(retained: [String])

    public var complete: Bool {
        if case .removed(let retained) = self { return retained.isEmpty }
        return true
    }
}

/// `command_uninstall` (`scripts/macos-provider-install.py:1493`), with the same order
/// of checks, tool calls and receipt writes, and the same messages. CLI only (§3.4,
/// §3.5): never an XPC verb. The setup helper's own plist and the pkg receipts are
/// `removeSetupHelper` (P6), run by the CLI after a complete removal.
extension Installer {
    static let acknowledgeMessage = "stopping the provider closes admission; notify the execution owner of active work (the provider "
        + "never cancels or kills consumers), then pass --acknowledge-active-work"

    public func uninstall(purge: Bool, removeAccounts: Bool, acknowledged: Bool) throws -> UninstallOutcome {
        try require(!removeAccounts || purge,
                    "--remove-accounts requires --purge: a recreated account with the same UID/UUID must never revive retained enrollment",
                    .invalidRequest)
        let read = try readReceipt()
        if read == nil, lstatInfo(try fs(Layout.tombstones)) != nil {
            out("Nothing installed by this installer (accounts were removed earlier; tombstones kept)")
            return .nothingInstalled
        }
        guard var receipt = read else { throw InstallError("no installation recorded by this installer", refusal: .notInstalled) }
        try require(acknowledged, Self.acknowledgeMessage, .invalidRequest)
        try checkInstallRoot()
        receipt.ensureCreating()
        var retained: [String] = []
        out("Uninstalling native provider (state, its secrets/ file store and accounts are preserved unless requested)")
        let daemon = try fs(Layout.daemonPlist)
        // Close admission and stop the service first; consumers are never signalled. Nothing is
        // disabled again once the plist is gone and nothing is loaded.
        if try lstatInfo(daemon) != nil || loaded() {
            try closeAdmission()
            try stop()
        }
        var plistGone = true
        if lstatInfo(daemon) != nil {
            let recorded = Set(receipt.versions.values.map(\.plistSHA256))
            if isRegularFile(daemon), recorded.contains(sha256(try readSmall(daemon))) {
                try act("remove \(Layout.daemonPlist)") { try posix(unlink(daemon), "unlink \(daemon)") }
            } else {
                plistGone = false
                retained.append("\(Layout.daemonPlist) (not written by this installer)")
            }
        }
        if plistGone, try disabled() {
            // The disable override would otherwise persist in launchd's database for this label.
            try tool(.launchctl, ["enable", Layout.service], mutating: true)
            out("  cleared the launchd disable override for \(Layout.label)")
        }
        for (version, record) in receipt.versions.sorted(by: { $0.key < $1.key }) {
            let destination = Layout.versionDir(version)
            let directory = try fs(destination)
            guard lstatInfo(directory) != nil else { continue }
            let problems = try verifyVersion(version, record)
            if problems.isEmpty {
                try act("remove \(destination)") { try removeTree(directory) }
            } else {
                retained.append("\(destination) (changed: \(problems.joined(separator: "; ")))")
            }
        }
        let identities = try fs(Layout.identities)
        if lstatInfo(identities) != nil {
            if sha256(try readSmall(identities)) == receipt.identitiesSHA256 {
                try act("remove \(Layout.identities)") { try posix(unlink(identities), "unlink \(identities)") }
            } else {
                retained.append("\(Layout.identities) (differs from the recorded identity)")
            }
        }
        for relative in ["run/human", "run/agent", "run/ssh", "run", "versions"] {
            try removeEmpty("\(Layout.installRoot)/\(relative)", &retained)
        }
        let stateDestination = "\(Layout.installRoot)/state"
        let state = try fs(stateDestination)
        if purge, lstatInfo(state) != nil {
            try require(isDirectory(state), "\(stateDestination) is not a directory")
            try act("purge \(stateDestination) (provider state, audit history, credential files and the secrets/ store)") {
                try removeTree(state)
            }
        } else if lstatInfo(state) != nil {
            out("  preserved \(stateDestination) (provider state, secrets/ file store and credential files; --purge removes it)")
        }
        receipt.status = "uninstalled"
        receipt.versions = [:]
        receipt.activeVersion = nil
        receipt.previousVersion = nil
        receipt.switching = nil
        receipt.lastSwitch = nil
        if removeAccounts {
            try self.removeAccounts(&receipt, &retained)
        } else {
            let names = receipt.created.users + receipt.created.groups
            if !names.isEmpty { out("  preserved accounts \(names.joined(separator: ", ")) (pass --purge --remove-accounts to remove them)") }
        }
        if removeAccounts && retained.isEmpty {
            // Tombstones stay in the install root so a later install never reuses a removed GeneratedUID.
            let path = try fs(Layout.receipt)
            try act("remove \(Layout.receipt)") { try posix(unlink(path), "unlink \(path)") }
        } else {
            try saveReceipt(receipt)
        }
        for item in retained { out("  retained: \(item)") }
        if !retained.isEmpty {
            out("Removal incomplete: retained resources are listed above; review them before removing anything by hand.")
        }
        return .removed(retained: retained)
    }

    /// `remove_empty`: an empty directory is removed, anything else is retained.
    /// Swift-only hardening beyond the Python installer (P6, §3.11): before the first
    /// deletion or switch, no component below the root prefix may be a symbolic link and
    /// the install root must be a real directory owned by root and not writable by group
    /// or others, so no later open that follows its parent can be redirected.
    func checkInstallRoot() throws {
        try checkAncestors(Layout.installRoot)
        let path = try fs(Layout.installRoot)
        guard let info = lstatInfo(path), info.st_mode & S_IFMT == S_IFDIR else {
            throw InstallError("refusing \(Layout.installRoot): not a real directory")
        }
        try require(try owner(path).0 == 0, "refusing \(Layout.installRoot): not owned by root")
        try require(info.st_mode & 0o022 == 0, "refusing \(Layout.installRoot): writable by group or others")
    }

    func removeEmpty(_ destination: String, _ retained: inout [String]) throws {
        let path = try fs(destination)
        guard lstatInfo(path) != nil else { return }
        guard isDirectory(path) else {
            retained.append("\(destination) (not a directory)")
            return
        }
        let contents = try listDirectory(path)
        if contents.isEmpty {
            try act("remove empty \(destination)") { try posix(rmdir(path), "rmdir \(path)") }
        } else {
            retained.append("\(destination) (not empty: \(contents.prefix(5).joined(separator: ", ")))")
        }
    }

    /// `remove_accounts`: only when nothing provider-owned was retained; tombstones are
    /// written before the first deletion.
    func removeAccounts(_ receipt: inout Receipt, _ retained: inout [String]) throws {
        let creating = receipt.creating ?? Receipt.Accounts()
        let names = receipt.created.users + receipt.created.groups + creating.users + creating.groups
        if !retained.isEmpty {
            retained.append("accounts " + (names.isEmpty ? "none" : names.joined(separator: ", "))
                            + " (not removed: provider resources were retained, so a recreated account could reach them)")
            return
        }
        let values = try PlanValues.fromReceipt(receipt.inputs, version: "0.0.0")
        var planned: [String: PlannedUser] = [:]
        for user in values.plannedUsers { planned[user.name] = user }
        let tombstones = try readTombstones()
        let recorded = Set(tombstones.map(\.uuid))
        let new = (receipt.created.users + creating.users).compactMap { name -> Tombstone? in
            guard let user = planned[name], !recorded.contains(user.uuid) else { return nil }
            return Tombstone(name: name, uid: user.uid, uuid: user.uuid)
        }
        if !new.isEmpty { try saveTombstones(tombstones + new) }
        for pair in receipt.membershipsAdded {
            let (user, group) = (pair[0], pair[1])
            if try !receipt.created.users.contains(user) && !receipt.created.groups.contains(group) && members(group).contains(user) {
                try tool(.dseditgroup, ["-o", "edit", "-d", user, "-t", "user", group], mutating: true)
            }
            if let index = receipt.membershipsAdded.firstIndex(of: pair) { receipt.membershipsAdded.remove(at: index) }
            try saveReceipt(receipt)
        }
        for kind in ["users", "groups"] {
            for inCreated in [true, false] {
                let list = kind == "users" ? (inCreated ? receipt.created.users : receipt.creating?.users ?? [])
                                           : (inCreated ? receipt.created.groups : receipt.creating?.groups ?? [])
                for name in list {
                    let present = kind == "users" ? try users().keys.contains(name) : try groups().keys.contains(name)
                    if present {
                        if kind == "users" {
                            try tool(.dscl, [".", "-delete", "/Users/\(name)"], mutating: true)
                        } else {
                            try tool(.dseditgroup, ["-o", "delete", name], mutating: true)
                        }
                    } else {
                        out("  \(kind.dropLast()) \(name) is already absent")
                    }
                    receipt.forget(name, users: kind == "users", inCreated: inCreated)
                    try saveReceipt(receipt)
                }
            }
        }
        for name in receipt.adopted.users + receipt.adopted.groups { out("  kept adopted account \(name) (not created by this installer)") }
    }

    func saveTombstones(_ removed: [Tombstone]) throws {
        let entries = removed.map { JSON.object([("name", .string($0.name)), ("uid", .int($0.uid)), ("uuid", .string($0.uuid))]) }
        let document = JSON.object([("label", .string(Layout.label)), ("removed", .array(entries)),
                                    ("schema", .int(Layout.tombstonesSchema))])
        try writeFile(Layout.tombstones, Data((document.encoded(sortKeys: true) + "\n").utf8), uid: 0, gid: 0, mode: 0o644, replace: true)
    }
}

extension Receipt {
    /// Removes one name from `created` or `creating` (the first occurrence, as `list.remove`).
    mutating func forget(_ name: String, users: Bool, inCreated: Bool) {
        func drop(_ list: inout [String]) { if let index = list.firstIndex(of: name) { list.remove(at: index) } }
        if inCreated {
            if users { drop(&created.users) } else { drop(&created.groups) }
        } else if creating != nil {
            if users { drop(&creating!.users) } else { drop(&creating!.groups) }
        }
    }
}
