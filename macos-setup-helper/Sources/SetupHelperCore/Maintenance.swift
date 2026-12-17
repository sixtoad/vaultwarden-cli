import Foundation

/// The two root commands of the CLI that are not verbs (§3.4, §3.5, P6): never on
/// XPC, never run by the companion, never in `Verb` or the rights table.
///   sudo vw-setup-helper uninstall [--purge [--remove-accounts]] --acknowledge-active-work
///   sudo vw-setup-helper rollback [--to-version X] --confirm-state-compatible --acknowledge-active-work
/// Their flags and checks are the Python installer's (`uninstall`, `rollback`), on the
/// same receipt.
public enum MaintenanceCommand: String, CaseIterable, Sendable {
    case uninstall, rollback
}

public struct UninstallRequest: Equatable {
    public var purge = false
    public var removeAccounts = false
    public var acknowledged = false
    public init(purge: Bool = false, removeAccounts: Bool = false, acknowledged: Bool = false) {
        (self.purge, self.removeAccounts, self.acknowledged) = (purge, removeAccounts, acknowledged)
    }
}

public struct RollbackRequest: Equatable {
    public var toVersion: String?
    public var confirmStateCompatible = false
    public var acknowledged = false
    public init(toVersion: String? = nil, confirmStateCompatible: Bool = false, acknowledged: Bool = false) {
        (self.toVersion, self.confirmStateCompatible, self.acknowledged) = (toVersion, confirmStateCompatible, acknowledged)
    }
}

public enum MaintenanceRequest: Equatable {
    case uninstall(UninstallRequest)
    case rollback(RollbackRequest)

    public static let usage = """
               sudo vw-setup-helper uninstall [--purge [--remove-accounts]] --acknowledge-active-work
               sudo vw-setup-helper rollback [--to-version X] --confirm-state-compatible --acknowledge-active-work
        """

    /// The flags as the Python installer's parser takes them: each at most once,
    /// `--to-version` with a non-empty value. The rules between flags (`--remove-accounts`
    /// needs `--purge`, the acknowledgements) are the installer's refusals, not usage.
    public static func parse(_ command: MaintenanceCommand, _ arguments: [String]) -> Result<MaintenanceRequest, UsageError> {
        let switches: Set<String> = command == .uninstall
            ? ["--purge", "--remove-accounts", "--acknowledge-active-work"]
            : ["--confirm-state-compatible", "--acknowledge-active-work"]
        var seen: Set<String> = []
        var toVersion: String?
        var index = 0
        while index < arguments.count {
            let flag = arguments[index]
            guard switches.contains(flag) || (command == .rollback && flag == "--to-version") else {
                return .failure(UsageError("\(command.rawValue): unknown option \(flag)"))
            }
            guard seen.insert(flag).inserted else { return .failure(UsageError("\(command.rawValue): \(flag) given twice")) }
            if flag == "--to-version" {
                guard index + 1 < arguments.count, !arguments[index + 1].isEmpty, !arguments[index + 1].hasPrefix("--") else {
                    return .failure(UsageError("rollback: --to-version needs a version"))
                }
                toVersion = arguments[index + 1]
                index += 2
            } else {
                index += 1
            }
        }
        let acknowledged = seen.contains("--acknowledge-active-work")
        switch command {
        case .uninstall:
            return .success(.uninstall(UninstallRequest(purge: seen.contains("--purge"), removeAccounts: seen.contains("--remove-accounts"),
                                                        acknowledged: acknowledged)))
        case .rollback:
            return .success(.rollback(RollbackRequest(toVersion: toVersion, confirmStateCompatible: seen.contains("--confirm-state-compatible"),
                                                      acknowledged: acknowledged)))
        }
    }
}

/// The result of `uninstall`: `complete` is false when something was retained (exit 3).
public struct UninstallResult: Equatable {
    public var json: JSON
    public var complete: Bool
}

public protocol MaintenanceEngine {
    /// `removeHelper`: after a complete provider removal (or with no provider recorded),
    /// also remove the setup helper's LaunchDaemon and the pkg receipts (§3.5).
    func uninstall(_ request: UninstallRequest, removeHelper: Bool) throws -> UninstallResult
    func rollback(_ request: RollbackRequest) throws -> JSON
}

extension SetupEngine: MaintenanceEngine {
    public func uninstall(_ request: UninstallRequest, removeHelper: Bool) throws -> UninstallResult {
        let installer = installer()
        return try installer.withInstallerLock {
            var pairs: [(String, JSON)] = []
            var complete = true
            do {
                switch try installer.uninstall(purge: request.purge, removeAccounts: request.removeAccounts,
                                               acknowledged: request.acknowledged) {
                case .nothingInstalled:
                    pairs.append(("provider", .string("nothing_installed")))
                case .removed(let retained):
                    complete = retained.isEmpty
                    pairs += [("provider", .string(complete ? "uninstalled" : "incomplete")), ("retained", .strings(retained))]
                }
            } catch let error as InstallError where error.refusal == .notInstalled && removeHelper {
                // A pkg installed but never set up: the provider part has nothing to do.
                installer.out("No provider installation recorded by this installer; removing the setup helper only")
                pairs.append(("provider", .string("not_installed")))
            }
            if removeHelper && complete {
                let removal = try installer.removeSetupHelper()
                complete = removal.retained.isEmpty
                pairs.append(("setup_helper", removal.json))
            }
            return UninstallResult(json: .object(pairs), complete: complete)
        }
    }

    public func rollback(_ request: RollbackRequest) throws -> JSON {
        let installer = installer()
        return try installer.withInstallerLock {
            switch try installer.rollback(toVersion: request.toVersion, confirmStateCompatible: request.confirmStateCompatible,
                                          acknowledged: request.acknowledged) {
            case .alreadyRolledBack(let version):
                return .object([("rollback", .string("already_rolled_back")), ("version", .string(version))])
            case .switched(let from, let to):
                return .object([("rollback", .string("switched")), ("from", .string(from)), ("to", .string(to))])
            }
        }
    }
}
