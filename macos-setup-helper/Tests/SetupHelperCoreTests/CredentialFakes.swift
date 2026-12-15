import Foundation
@testable import SetupHelperCore

/// The installation as the P4 verbs see it: state files by name, the service state
/// and the lock, all in memory.
final class FakeCredentialHost: CredentialHost {
    var loaded = false
    var files: [String: Data] = [:]
    var fileProblems: [String: [String]] = [:]
    var secretIssues: [String] = []
    var verificationError: InstallError?
    private(set) var locked = 0
    private(set) var events: [String] = []

    static let account = ProviderAccount(name: "_vwaccess", uid: 480, gid: 480, stateRoot: "/root/Library/VaultwardenAccess/state",
                                         executables: [.accessd: "/v/vaultwarden-accessd", .cli: "/v/vw-access"])

    func withLock<T>(_ body: () throws -> T) throws -> T {
        locked += 1
        defer { locked -= 1 }
        return try body()
    }

    func activeProvider() throws -> ProviderAccount {
        events.append("verify")
        if let verificationError { throw verificationError }
        return Self.account
    }

    func serviceLoaded() throws -> Bool { loaded }

    func stateFileProblems(_ name: String) throws -> [String]? {
        guard files[name] != nil else { return nil }
        return fileProblems[name] ?? []
    }

    func secretProblems() -> [String] { secretIssues }

    func readStateFile(_ name: String) throws -> Data? { files[name] }

    func installStateFile(staged: String, as name: String) throws {
        events.append("install \(staged) \(name)")
        if files[name] != nil { throw InstallError("exists", refusal: .exists) }
        files[name] = files.removeValue(forKey: staged)
    }

    func removeStaged(_ staged: String) throws {
        events.append("remove \(staged)")
        files[staged] = nil
    }
}

/// Records each invocation (with what it would read on stdin) and answers from a script.
final class FakeProviderRunner: ProviderRunner {
    struct Answer {
        var code: Int32 = 0
        var stdout = ""
        /// Runs "in the child": e.g. writes the staged file into the fake host.
        var effect: (ProviderInvocation) -> Void = { _ in }
    }

    var answers: [Answer] = []
    private(set) var invocations: [ProviderInvocation] = []

    func run(_ invocation: ProviderInvocation) throws -> ProviderOutcome {
        invocations.append(invocation)
        let answer = answers.isEmpty ? Answer() : answers.removeFirst()
        answer.effect(invocation)
        return ProviderOutcome(code: answer.code, stdout: Data(answer.stdout.utf8))
    }
}
