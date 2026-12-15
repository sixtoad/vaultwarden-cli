import Foundation

/// The provider account and the verified binaries a credential verb runs.
public struct ProviderAccount: Equatable {
    public var name: String
    public var uid: UInt32
    public var gid: UInt32
    /// Host path of `state/` (the provider's `--state-root`).
    public var stateRoot: String
    /// Host paths of the active version's binaries, verified just before use.
    public var executables: [ProviderProgram: String]

    public init(name: String, uid: UInt32, gid: UInt32, stateRoot: String, executables: [ProviderProgram: String]) {
        (self.name, self.uid, self.gid, self.stateRoot, self.executables) = (name, uid, gid, stateRoot, executables)
    }
}

/// What the P4 verbs need from the installation: the installer in the helper, a
/// fake in the tests.
public protocol CredentialHost {
    func withLock<T>(_ body: () throws -> T) throws -> T
    /// The installed receipt's provider account, after the active version's binaries
    /// were re-hashed against the receipt (§7: verified before every spawn).
    func activeProvider() throws -> ProviderAccount
    /// Whether launchd has the provider loaded (running, starting or throttled).
    func serviceLoaded() throws -> Bool
    /// Problems of one of `Layout.stateFiles` against the plan; nil when absent.
    func stateFileProblems(_ name: String) throws -> [String]?
    /// Problems of the stored client secret (`credential_status`'s check).
    func secretProblems() -> [String]
    /// Bytes of one of `Layout.stateFiles`, nil when absent.
    func readStateFile(_ name: String) throws -> Data?
    /// Moves a provider-written staging file of `state/` to `name`; refuses `exists`
    /// when `name` appeared meanwhile (never replaces).
    func installStateFile(staged: String, as name: String) throws
    /// Removes a stale staging file of `state/` (never follows a link).
    func removeStaged(_ staged: String) throws
}

/// The production host: the installer port over `/` (or a test root with fake tools).
struct InstallerCredentialHost: CredentialHost {
    let installer: Installer

    func withLock<T>(_ body: () throws -> T) throws -> T { try installer.withInstallerLock(body) }

    private func installed() throws -> (Receipt, String, PlanValues) {
        let receipt = try installer.installedReceipt()
        let active = receipt.activeVersion!
        return (receipt, active, try PlanValues.fromReceipt(receipt.inputs, version: active))
    }

    private func statePath(_ name: String) throws -> String {
        try require(!name.contains("/") && !name.isEmpty && name != "." && name != "..", "invalid state file name \(name)")
        return try installer.fs("\(Layout.installRoot)/state/\(name)")
    }

    func activeProvider() throws -> ProviderAccount {
        let (receipt, active, values) = try installed()
        guard let record = receipt.versions[active] else { throw InstallError("the receipt records no version \(active)") }
        let problems = try installer.verifyVersion(active, record)
        try require(problems.isEmpty, "active version \(active) failed verification: " + problems.joined(separator: "; "))
        var executables: [ProviderProgram: String] = [:]
        for program in [ProviderProgram.accessd, .cli] {
            executables[program] = try installer.fs("\(Layout.versionDir(active))/\(program.rawValue)")
        }
        return ProviderAccount(name: values.providerAccount, uid: UInt32(values.providerUID), gid: UInt32(values.providerGID),
                               stateRoot: try installer.fs("\(Layout.installRoot)/state"), executables: executables)
    }

    func serviceLoaded() throws -> Bool { try installer.loaded() }

    func stateFileProblems(_ name: String) throws -> [String]? {
        let (_, _, values) = try installed()
        guard let entry = PlanLayout(values).files.first(where: { $0.path == "\(Layout.installRoot)/state/\(name)" }) else {
            throw InstallError("\(name) is not a provider state file")
        }
        return try installer.inspect(entry, .file)
    }

    func secretProblems() -> [String] {
        guard let (_, _, values) = try? installed() else { return ["no installation recorded by this installer"] }
        return installer.secretStoreProblems(PlanLayout(values))
    }

    func readStateFile(_ name: String) throws -> Data? {
        let path = try statePath(name)
        guard lstatInfo(path) != nil else { return nil }
        return try installer.readSmall(path)
    }

    func installStateFile(staged: String, as name: String) throws {
        let (from, to) = (try statePath(staged), try statePath(name))
        guard renamex_np(from, to, UInt32(RENAME_EXCL)) == 0 else {
            if errno == EEXIST { throw InstallError("state/\(name) appeared meanwhile; nothing replaced", refusal: .exists) }
            throw posixError("rename state/\(staged)")
        }
        syncDir((to as NSString).deletingLastPathComponent)
    }

    func removeStaged(_ staged: String) throws {
        let path = try statePath(staged)
        guard lstatInfo(path) != nil else { return }
        try posix(unlink(path), "unlink \(path)")
    }
}
