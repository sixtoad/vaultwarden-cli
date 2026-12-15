import Foundation

/// Where the installer logic runs: `/` with the system tools in production, a
/// temporary root with fake tools in tests.
public struct InstallEnvironment {
    public var root: String
    public var tools: ToolRunner
    /// The helper's own version: the provider version the pkg of this helper ships.
    public var version: String
    /// Owners accepted by the code-trust check of the pkg's provider bundle (root only in production).
    public var trustedOwners: Set<UInt32>
    public var policy: SignaturePolicy
    public var random: PlanChoice.RandomUUID
    /// How long `service.start` waits for launchd to report the provider running.
    public var startWait: TimeInterval = 10
    /// Runs the active version's provider binaries as the provider account (P4 verbs).
    public var provider: ProviderRunner = ProviderSpawner()

    public init(root: String, tools: ToolRunner, version: String, trustedOwners: Set<UInt32> = [0],
                policy: SignaturePolicy = .team(Layout.teamID), random: @escaping PlanChoice.RandomUUID = PlanChoice.secureRandomUUID) {
        self.root = root
        self.tools = tools
        self.version = version
        self.trustedOwners = trustedOwners
        self.policy = policy
        self.random = random
    }

    public static func system(version: String) -> InstallEnvironment {
        InstallEnvironment(root: "/", tools: ProcessToolRunner.system, version: version)
    }
}

/// The verbs over the installer port (§7), shared by XPC, the CLI (§9) and the
/// postinstall (P3; P4's credential verbs are in `CredentialVerbs.swift`). Every
/// mutating verb holds the installer lock. Results are JSON objects with no
/// secret; a refusal is an `InstallError` with its wire class.
public final class SetupEngine {
    let environment: InstallEnvironment
    let out: (String) -> Void

    public init(_ environment: InstallEnvironment, out: @escaping (String) -> Void = { _ in }) {
        self.environment = environment
        self.out = out
    }

    func installer() -> Installer {
        let installer = Installer(root: environment.root, tools: environment.tools, out: out)
        installer.startWait = environment.startWait
        installer.startPoll = min(installer.startPoll, environment.startWait)
        return installer
    }

    /// The pkg's provider bundle of this helper's version, after the code-trust check.
    func bundle(_ installer: Installer) throws -> ProviderBundle {
        let directory = Layout.pkgBundle(environment.version)
        let files = ["Contents/Resources/bundle.json"] + Layout.binaries.map { "\(Layout.bundleHelpers)/\($0)" }
        try installer.checkCodeTrust(files.map { "\(directory)/\($0)" }, owners: environment.trustedOwners)
        return try ProviderBundle.load(try installer.fs(directory), version: environment.version)
    }

    public func status() -> JSON { installer().installationStatus() }

    public func providerSetup(operatorUID: Int) throws -> JSON {
        let installer = installer()
        return try installer.withInstallerLock {
            let plan = try installer.setupPlan(version: environment.version, operatorUID: operatorUID, random: environment.random)
            let outcome = try installer.setup(plan, bundle: try bundle(installer), policy: environment.policy)
            let values = outcome.values
            return .object([
                ("operator", .string(outcome.operatorName)), ("version", .string(values.version)),
                ("provider_account", .string(values.providerAccount)), ("provider_uid", .int(values.providerUID)),
                ("provider_group", .string(values.providerGroup)), ("provider_gid", .int(values.providerGID)),
                ("human_group", .string(values.humanGroup)), ("human_gid", .int(values.humanGID)),
                ("agent_group", .string(values.agentGroup)), ("agent_gid", .int(values.agentGID)),
                ("credentials", .string(outcome.credentialsComplete ? "present" : "incomplete")),
                ("service", .string("disabled")), ("relogin_required", .bool(outcome.reloginRequired))])
        }
    }

    public func operatorAdd(callerUID: Int) throws -> JSON {
        let installer = installer()
        return try installer.withInstallerLock {
            let outcome = try installer.operatorAdd(callerUID: callerUID)
            return .object([("operator", .string(outcome.operatorName)), ("group", .string(outcome.group)),
                            ("membership", .string(outcome.added ? "added" : "present")), ("relogin_required", .bool(outcome.added))])
        }
    }

    public func serviceStart() throws -> JSON {
        let installer = installer()
        return try installer.withInstallerLock {
            try installer.startService()
            return .object([("service", .string("running"))])
        }
    }

    public func serviceStop() throws -> JSON {
        let installer = installer()
        return try installer.withInstallerLock {
            try installer.stopService()
            return .object([("service", .string("stopped"))])
        }
    }

    /// postinstall step 4 (§3.1): with an installed receipt, switch the provider to this
    /// pkg's version (Q4 (a): unconditionally, the pkg's ReadMe says so). The same version
    /// only converges an interrupted switch; without a receipt nothing is done (D2).
    public func postinstallUpgrade() throws -> PostinstallUpgrade {
        let installer = installer()
        return try installer.withInstallerLock {
            guard let receipt = try installer.readReceipt() else { return .noInstallation }
            guard receipt.status == "installed", let active = receipt.activeVersion else { return .noInstallation }
            if active == environment.version && receipt.switching == nil { return .current(active) }
            if let installed = SemanticVersion(active), let new = SemanticVersion(environment.version), new < installed {
                throw InstallError("the active provider \(active) is newer than this package (\(environment.version)); "
                                   + "a downgrade is never done by the package (§10.4): use the installer's rollback verb")
            }
            let bundle = try bundle(installer)
            switch try installer.upgrade(bundle: bundle, policy: environment.policy) {
            case .alreadyActive(let version): return .current(version)
            case .switched(let from, let to): return .upgraded(from: from, to: to)
            }
        }
    }
}

public enum PostinstallUpgrade: Equatable {
    case noInstallation
    case current(String)
    case upgraded(from: String, to: String)
}

extension SetupEngine {
    /// §3.5: old helper versions under `libexec/` are pruned, keeping the current one
    /// and the newest older one (for a rollback). Only real directories with a version
    /// name older than this helper are removed; `current`, newer names and anything
    /// else are left alone.
    public func pruneHelperVersions() throws -> [String] {
        let installer = installer()
        let libexec = try installer.fs(Layout.libexec)
        guard isDirectory(libexec), let current = SemanticVersion(environment.version) else { return [] }
        let versions = try listDirectory(libexec).filter { name in
            PlanRules.isVersion(name) && isDirectory("\(libexec)/\(name)") && name != environment.version
        }
        let older = versions.compactMap { name in SemanticVersion(name).map { (name, $0) } }.filter { $0.1 < current }
        let keep = older.max { $0.1 < $1.1 }?.0
        var removed: [String] = []
        for name in older.map(\.0).sorted() where name != keep {
            try removeTree("\(libexec)/\(name)")
            removed.append(name)
        }
        return removed
    }
}
