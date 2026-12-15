import Foundation

/// `command_status` (`:1584-1694`) as data: the same checks, reported as a JSON
/// object for the `status` verb (§7) and as lines for the CLI. Read-only.
extension Installer {
    public func installationStatus() -> JSON {
        var report: [(String, JSON)] = []
        let receipt: Receipt?
        do {
            receipt = try readReceipt()
        } catch {
            return .object([("receipt", .string("unreadable")), ("problems", .strings(["\(error)"]))])
        }
        guard var receipt else { return .object([("receipt", .string("absent"))]) }
        receipt.ensureCreating()
        report += [("receipt", .string("present")), ("receipt_status", .string(receipt.status)),
                   ("active_version", receipt.activeVersion.map(JSON.string) ?? .null),
                   ("previous_version", receipt.previousVersion.map(JSON.string) ?? .null),
                   ("versions", .strings(receipt.versions.keys.sorted())),
                   ("created_accounts", .strings(receipt.created.users + receipt.created.groups)),
                   ("adopted_accounts", .strings(receipt.adopted.users + receipt.adopted.groups))]
        guard receipt.status == "installed", let active = receipt.activeVersion else { return .object(report) }
        var problems: [String] = []
        if let pending = receipt.switching {
            problems.append("\(pending.kind) switch to \(pending.to) is pending (from \(pending.from ?? "None")); "
                            + "the service was not verified running: re-run the same command")
        }
        do {
            let values = try PlanValues.fromReceipt(receipt.inputs, version: active)
            let layout = PlanLayout(values)
            let (accounts, accountProblems) = try accountReport(values)
            report.append(("accounts", .array(accounts)))
            problems += accountProblems
            for entry in layout.directories {
                do {
                    problems += try inspect(entry, .dir) ?? ["\(entry.path) is missing"]
                } catch {
                    problems.append("\(entry.path) unreadable: \(error)")
                }
            }
            var versions: [(String, JSON)] = []
            for version in receipt.versions.keys.sorted() {
                let found = (try? verifyVersion(version, receipt.versions[version]!)) ?? ["\(version) unreadable"]
                problems += found
                versions.append((version, .string(found.isEmpty ? "verified" : "failed")))
            }
            report.append(("version_checks", .object(versions)))
            for (destination, expected) in [(Layout.identities, receipt.identitiesSHA256),
                                            (Layout.daemonPlist, receipt.versions[active]?.plistSHA256 ?? "")] {
                guard let found = try inspect(layout.file(destination)!, .file) else {
                    problems.append("\(destination) is missing")
                    continue
                }
                problems += found
                if sha256(try readSmall(try fs(destination))) != expected {
                    problems.append("\(destination) differs from the recorded copy for the active version \(active)")
                }
            }
            let credentials = credentialStatus(layout)
            report.append(("credentials", .string(credentials.complete ? "present" : "incomplete")))
            report.append(("credential_problems", .strings(credentials.problems)))
            report.append(("credential_files", credentialFiles(layout)))
            report.append(("sockets", socketReport()))
            let info = try serviceInfo(), disabled = try self.disabled()
            var service: [(String, JSON)] = [("loaded", .bool(info != nil)), ("disabled", .bool(disabled))]
            if let info {
                service += [("state", .string(info["state"] ?? "unknown")), ("pid", info["pid"].map(JSON.string) ?? .null),
                            ("last_exit_code", .string(info["last exit code"] ?? "unknown"))]
            }
            report.append(("service", .object(service)))
        } catch {
            problems.append("\(error)")
        }
        report.append(("problems", .strings(problems)))
        return .object(report)
    }

    func accountReport(_ values: PlanValues) throws -> ([JSON], [String]) {
        var lines: [JSON] = [], problems: [String] = []
        let users = try self.users(), groups = try self.groups(), uuids = try userUUIDs()
        var operatorName = Self.byID(users)[values.operatorUID]
        if operatorName == nil {
            problems.append("operator UID \(values.operatorUID) has no account")
            operatorName = "operator"
        }
        for user in values.plannedUsers {
            let primary = users.keys.contains(user.name) ? try readAttribute("Users", user.name, "PrimaryGroupID") : nil
            let uid = users[user.name] ?? nil
            lines.append(.object([("kind", .string("user")), ("name", .string(user.name)), ("role", .string(user.role)),
                                  ("uid", uid.map(JSON.int) ?? .null), ("primary_gid", .string(primary?.joined(separator: " ") ?? "none"))]))
            if uid != user.uid || uuids[user.name] != user.uuid || primary != [String(user.primaryGID)] {
                problems.append("user \(user.name) is missing or differs from the plan")
            }
        }
        for group in values.plannedGroups(operator: operatorName!) {
            let current = groups.keys.contains(group.name) ? Set(try members(group.name)) : []
            let gid = groups[group.name] ?? nil
            lines.append(.object([("kind", .string("group")), ("name", .string(group.name)), ("gid", gid.map(JSON.int) ?? .null),
                                  ("members", .strings(current.sorted()))]))
            if gid != group.gid {
                problems.append("group \(group.name) is missing or has another GID")
            } else if current != group.members {
                problems.append("group \(group.name) members \(pyList(current.sorted())) differ from the plan \(pyList(group.members.sorted()))")
            }
        }
        func exists(_ user: String, _ group: String) -> Bool { (users[user] ?? nil) != nil && (groups[group] ?? nil) != nil }
        for (user, group) in values.requiredMemberships(operator: operatorName!) where exists(user, group) {
            if !(try isMember(user, group)) { problems.append("\(user) is not a member of \(group)") }
        }
        for (user, group) in values.forbiddenMemberships where exists(user, group) {
            if try isMember(user, group) { problems.append("\(user) is a member of \(group); a restricted identity must not be") }
        }
        return (lines, problems)
    }

    func socketReport() -> JSON {
        var result: [(String, JSON)] = []
        for relative in ["run/human", "run/agent"] {
            guard let path = try? fs("\(Layout.installRoot)/\(relative)"), lstatInfo(path) != nil else {
                result.append((relative, .string("missing")))
                continue
            }
            guard let names = try? listDirectory(path) else {
                result.append((relative, .string("unreadable (run status as root or as the operator)")))
                continue
            }
            result.append((relative, .array(names.map { name in
                let isSocket = lstatInfo("\(path)/\(name)").map { $0.st_mode & S_IFMT == S_IFSOCK } ?? false
                return .object([("name", .string(name)), ("socket", .bool(isSocket))])
            })))
        }
        return .object(result)
    }
}
