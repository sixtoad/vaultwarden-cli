import Foundation

/// `account_actions` and `apply_accounts` (`scripts/macos-provider-install.py:815-943`):
/// every account and membership is checked before any write, groups and users are
/// created in plan order, and a user record is created WITH its GeneratedUID first.
extension Installer {
    static func byID(_ table: [String: Int?]) -> [Int: String] {
        var result: [Int: String] = [:]
        for name in table.keys.sorted() { if let id = table[name] ?? nil { result[id] = name } }
        return result
    }

    func accountActions(_ values: PlanValues, _ receipt: inout Receipt, adopt: Bool,
                        tombstones: [Tombstone] = []) throws -> AccountActions {
        receipt.ensureCreating()
        let created = receipt.created, creating = receipt.creating!, adopted = receipt.adopted
        let users = try self.users(), groups = try self.groups(), uuids = try userUUIDs()
        let usersByID = Self.byID(users), groupsByID = Self.byID(groups)
        guard let operatorName = usersByID[values.operatorUID] else {
            throw InstallError("operator UID \(values.operatorUID) has no account", refusal: .operatorMismatch)
        }
        try require(uuids[operatorName] == values.operatorUUID, "operator \(operatorName) GeneratedUID differs from the plan", .operatorMismatch)
        try require(operatorName != values.providerAccount, "operator and provider accounts must differ")
        var actions = AccountActions(operator: operatorName)
        for group in values.plannedGroups(operator: operatorName) {
            let name = group.name, gid = group.gid
            if groups.keys.contains(name) {
                let current = groups[name]!
                if creating.groups.contains(name) {
                    // Half-created by an interrupted run: finish it, never take over a different identity.
                    try require(current == nil || current == gid, "group \(name) was being created but has GID \(current.map(String.init) ?? "None"); inspect it")
                    try require((groupsByID[gid] ?? name) == name, "GID \(gid) is already used by group \(groupsByID[gid] ?? "None")")
                    actions.finishGroups.append(group)
                    continue
                }
                try require(current != nil, "group \(name) exists without a PrimaryGroupID and was not created by this installer; inspect it")
                try require(current == gid, "group \(name) exists with GID \(current!), plan requires \(gid)")
                if !created.groups.contains(name) && !adopted.groups.contains(name) {
                    try require(adopt, "group \(name) already exists and was not created by this installer; pass --adopt-existing-accounts after reviewing it", .exists)
                    try require(gid >= Layout.minAdoptableGID && !PlanRules.wellKnownNames.contains(name),
                                "group \(name) (GID \(gid)) is a system group (GID below \(Layout.minAdoptableGID) or a well-known name); refusing to adopt it")
                    actions.adoptGroups.append(name)
                }
            } else {
                try require(groupsByID[gid] == nil, "GID \(gid) is already used by group \(groupsByID[gid] ?? "None")")
                actions.createGroups.append(group)
            }
        }
        let removed = Set(tombstones.map(\.uuid))
        for user in values.plannedUsers {
            let name = user.name, uid = user.uid, uuid = user.uuid
            try require(!removed.contains(uuid), "the GeneratedUID planned for \(name) belonged to an account removed by this installer "
                        + "(\(Layout.tombstones)); choose a new GeneratedUID")
            if users.keys.contains(name) {
                let current = users[name]!
                if creating.users.contains(name) {
                    try require(current == nil || current == uid, "user \(name) was being created but differs from the plan; inspect it")
                    // macOS 27 assigns a GeneratedUID to a record created without one and refuses to change it.
                    try require(uuids[name] == nil || uuids[name] == uuid,
                                "user \(name) was being created but has GeneratedUID \(PlanRules.generatedUID(uuids[name] ?? "")), plan requires "
                                + "\(PlanRules.generatedUID(uuid)); macOS does not let it change. Delete the half-created record "
                                + "(sudo dscl . -delete /Users/\(name)) and run install again")
                    try require((usersByID[uid] ?? name) == name, "UID \(uid) is already used by user \(usersByID[uid] ?? "None")")
                    actions.finishUsers.append(user)
                    continue
                }
                try require(current != nil, "user \(name) exists without a UniqueID and was not created by this installer; inspect it")
                try require(current == uid, "user \(name) exists with UID \(current!), plan requires \(uid)")
                try require(uuids[name] == uuid, "user \(name) GeneratedUID differs from the plan")
                let primary = try readAttribute("Users", name, "PrimaryGroupID")
                try require(primary == [String(user.primaryGID)], "user \(name) primary group differs from the plan")
                if !created.users.contains(name) && !adopted.users.contains(name) {
                    try require(adopt, "user \(name) already exists and was not created by this installer; pass --adopt-existing-accounts after reviewing it", .exists)
                    let shell = try readAttribute("Users", name, "UserShell") ?? []
                    try require(shell.first.map(Layout.nologinShells.contains) ?? false, "user \(name) has a login shell; refusing to adopt it")
                    if user.role == "agent" {
                        try require(try readAttribute("Users", name, "IsHidden") == ["1"], "agent account \(name) is not hidden; refusing to adopt it")
                    }
                    actions.adoptUsers.append(name)
                }
            } else {
                try require(usersByID[uid] == nil, "UID \(uid) is already used by user \(usersByID[uid] ?? "None")")
                try require(!uuids.values.contains(uuid), "the GeneratedUID planned for \(name) is already used by another user")
                actions.createUsers.append(user)
            }
        }
        // Exact membership: an existing group must not carry members outside the plan.
        for group in values.plannedGroups(operator: operatorName) where (groups[group.name] ?? nil) != nil {
            let extra = Set(try members(group.name)).subtracting(group.members)
            try require(extra.isEmpty, "group \(group.name) has members outside the plan (\(extra.sorted().joined(separator: ", "))); refusing")
        }
        for (user, group) in values.forbiddenMemberships where (users[user] ?? nil) != nil && (groups[group] ?? nil) != nil {
            try require(!(try isMember(user, group)), "\(user) is a member of \(group); a restricted identity must not be")
        }
        actions.memberships = values.plannedGroups(operator: operatorName).flatMap { group in group.members.sorted().map { ($0, group.name) } }
        return actions
    }

    func applyAccounts(_ values: PlanValues, _ actions: AccountActions, _ receipt: inout Receipt) throws {
        receipt.ensureCreating()
        func mark(_ users: Bool, _ name: String, from source: WritableKeyPath<Receipt, Receipt.Accounts?>?,
                  to target: WritableKeyPath<Receipt, Receipt.Accounts?>?) throws {
            func edit(_ accounts: inout Receipt.Accounts, add: Bool) {
                if users {
                    if add { if !accounts.users.contains(name) { accounts.users.append(name) } } else { accounts.users.removeAll { $0 == name } }
                } else {
                    if add { if !accounts.groups.contains(name) { accounts.groups.append(name) } } else { accounts.groups.removeAll { $0 == name } }
                }
            }
            if let source { edit(&receipt[keyPath: source]!, add: false) }
            if let target { edit(&receipt[keyPath: target]!, add: true) }
            try saveReceipt(receipt)
        }
        let order = values.plannedGroups(operator: actions.operator).map(\.name)
        let createNames = Set(actions.createGroups.map(\.name))
        for group in (actions.createGroups + actions.finishGroups).sorted(by: { order.firstIndex(of: $0.name)! < order.firstIndex(of: $1.name)! }) {
            if createNames.contains(group.name) {
                try mark(false, group.name, from: nil, to: \.creating)
                try tool(.dseditgroup, ["-o", "create", "-i", String(group.gid), "-r", group.realName, group.name], mutating: true)
            } else if (try groups()[group.name] ?? nil) == nil {
                try tool(.dscl, [".", "-create", "/Groups/\(group.name)", "PrimaryGroupID", String(group.gid)], mutating: true)
            }
            try mark(false, group.name, from: \.creating, to: \.createdOptional)
        }
        if !actions.adoptGroups.isEmpty {
            receipt.adopted.groups += actions.adoptGroups
            try saveReceipt(receipt)
        }
        let createUsers = Set(actions.createUsers.map(\.name)), finishUsers = Set(actions.finishUsers.map(\.name))
        for user in values.plannedUsers where createUsers.contains(user.name) || finishUsers.contains(user.name) {
            let record = "/Users/\(user.name)"
            let uuid = PlanRules.generatedUID(user.uuid)
            if createUsers.contains(user.name) {
                try mark(true, user.name, from: nil, to: \.creating)
                // Create the record WITH its GeneratedUID: macOS 27 assigns one to a bare record and then refuses to change it.
                try tool(.dscl, [".", "-create", record, "GeneratedUID", uuid], mutating: true)
            } else if try readAttribute("Users", user.name, "GeneratedUID") != [uuid] {
                try tool(.dscl, [".", "-create", record, "GeneratedUID", uuid], mutating: true)
            }
            for (attribute, value) in user.attributes where attribute != "GeneratedUID" {
                try tool(.dscl, [".", "-create", record, attribute, value], mutating: true)
            }
            try mark(true, user.name, from: \.creating, to: \.createdOptional)
        }
        if !actions.adoptUsers.isEmpty {
            receipt.adopted.users += actions.adoptUsers
            try saveReceipt(receipt)
        }
        for (user, group) in actions.memberships where !(try members(group).contains(user)) {
            if !receipt.membershipsAdded.contains([user, group]) {
                receipt.membershipsAdded.append([user, group])
                try saveReceipt(receipt)
            }
            try tool(.dseditgroup, ["-o", "edit", "-a", user, "-t", "user", group], mutating: true)
        }
        // opendirectoryd caches membership: flush it so the checks below see the new records.
        try tool(.dsmemberutil, ["flushcache"], mutating: false)
        let check = try accountActions(values, &receipt, adopt: false)
        try require(!check.needsCreation, "accounts are not visible after creation")
        for (user, group) in values.requiredMemberships(operator: actions.operator) {
            try require(try isMember(user, group), "\(user) is not a member of \(group) after creation")
        }
    }
}

extension Receipt {
    /// `created` through the same optional key path as `creating`, for `mark`.
    var createdOptional: Accounts? {
        get { created }
        set { if let newValue { created = newValue } }
    }
}
