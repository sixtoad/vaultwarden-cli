import Foundation

/// `plan_users`, `plan_groups`, `forbidden_memberships`, `required_memberships`,
/// `user_attributes` (`scripts/macos-provider-install.py:773-807`).
struct PlannedUser: Equatable {
    let name: String
    let uid: Int
    let uuid: String
    let primaryGID: Int
    let realName: String
    let role: String

    var attributes: [(String, String)] {
        [("UniqueID", String(uid)), ("PrimaryGroupID", String(primaryGID)), ("GeneratedUID", PlanRules.generatedUID(uuid)),
         ("UserShell", Layout.nologinShell), ("NFSHomeDirectory", "/var/empty"), ("RealName", realName),
         ("Password", "*"), ("IsHidden", "1")]
    }
}

struct PlannedGroup {
    let name: String
    let gid: Int
    let realName: String
    let members: Set<String>
}

extension PlanValues {
    var plannedUsers: [PlannedUser] {
        var users = [PlannedUser(name: providerAccount, uid: providerUID, uuid: providerUUID, primaryGID: providerGID,
                                 realName: "Vaultwarden Access provider", role: "provider")]
        if let agent {
            users.append(PlannedUser(name: agent.account, uid: agent.uid, uuid: agent.uuid, primaryGID: agentGID,
                                     realName: "Vaultwarden Access restricted agent", role: "agent"))
        }
        return users
    }

    /// Agents belong to the agent group by primary GID only.
    func plannedGroups(operator: String) -> [PlannedGroup] {
        [PlannedGroup(name: providerGroup, gid: providerGID, realName: "Vaultwarden Access provider", members: []),
         PlannedGroup(name: humanGroup, gid: humanGID, realName: "Vaultwarden Access human socket", members: [providerAccount, `operator`]),
         PlannedGroup(name: agentGroup, gid: agentGID, realName: "Vaultwarden Access agent socket", members: [providerAccount])]
    }

    var forbiddenMemberships: [(String, String)] {
        var pairs = [(providerAccount, Layout.adminGroup)]
        for user in plannedUsers where user.role == "agent" {
            pairs += [humanGroup, providerGroup, Layout.adminGroup].map { (user.name, $0) }
        }
        return pairs
    }

    func requiredMemberships(operator: String) -> [(String, String)] {
        [(providerAccount, humanGroup), (`operator`, humanGroup), (providerAccount, agentGroup)]
            + plannedUsers.filter { $0.role == "agent" }.map { ($0.name, agentGroup) }
    }
}

/// What `account_actions` decided: what to create, finish or adopt.
struct AccountActions {
    var createGroups: [PlannedGroup] = []
    var finishGroups: [PlannedGroup] = []
    var adoptGroups: [String] = []
    var createUsers: [PlannedUser] = []
    var finishUsers: [PlannedUser] = []
    var adoptUsers: [String] = []
    var memberships: [(String, String)] = []
    let `operator`: String

    var needsCreation: Bool { !(createGroups.isEmpty && createUsers.isEmpty && finishGroups.isEmpty && finishUsers.isEmpty) }
}
