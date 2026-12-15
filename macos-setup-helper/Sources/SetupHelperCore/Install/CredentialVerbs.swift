import Foundation

/// The P4 verbs (§7): each runs a provider binary as the provider account, under the
/// installer lock, with the service stopped, and checks what it wrote. Requests go
/// to the child on stdin or as fixed flags; a secret only as an unread descriptor.
/// A refusal's message names the program and its exit code, never request content
/// nor the child's output.
public struct CredentialVerbs {
    let host: CredentialHost
    let runner: ProviderRunner

    public init(host: CredentialHost, runner: ProviderRunner) {
        self.host = host
        self.runner = runner
    }

    static let backendStaging = ".backend.json.staged"

    /// The account to run as, once the service is known to be stopped.
    private func stoppedProvider(_ verb: Verb) throws -> ProviderAccount {
        let account = try host.activeProvider()
        if try host.serviceLoaded() {
            throw InstallError("\(verb.rawValue) changes provider state: stop the provider first (service.stop)",
                               refusal: .serviceRunning)
        }
        return account
    }

    private func run(_ account: ProviderAccount, _ program: ProviderProgram, _ arguments: [String],
                     _ input: ProviderInput) throws -> ProviderOutcome {
        guard let executable = account.executables[program] else { throw InstallError("\(program.rawValue) is not installed") }
        return try runner.run(ProviderInvocation(program: program, executable: executable, arguments: arguments,
                                                 environment: ProcessToolRunner.environment, account: account.name,
                                                 uid: account.uid, gid: account.gid, input: input))
    }

    /// The setup modes' exit codes (`vaultwarden-accessd`, §3.9 D4).
    private func refusal(_ program: ProviderProgram, _ mode: String, _ code: Int32) -> InstallError {
        let refusal: Refusal
        switch code {
        case 2: refusal = .invalidRequest
        case 3: refusal = .exists
        case 4: refusal = .serviceRunning
        case 5: refusal = .credentialsIncomplete
        default: refusal = .internal
        }
        return InstallError("\(program.rawValue) \(mode) exited \(code)", refusal: refusal)
    }

    private func result(_ outcome: ProviderOutcome, _ mode: String) throws -> [String: JSON] {
        guard let value = try? JSONReader.parse(outcome.stdout), let pairs = value.pairs,
              Set(pairs.map(\.0)).count == pairs.count else {
            throw InstallError("vaultwarden-accessd \(mode) printed no result")
        }
        return Dictionary(uniqueKeysWithValues: pairs)
    }

    private func checkStateFiles(_ names: [String]) throws {
        for name in names {
            guard let problems = try host.stateFileProblems(name) else { throw InstallError("state/\(name) is missing after the run") }
            try require(problems.isEmpty, "state/\(name): " + problems.joined(separator: "; "))
        }
    }

    public func tlsCreate(_ request: TLSCreateRequest) throws -> JSON {
        try host.withLock {
            let account = try stoppedProvider(.tlsCreate)
            var arguments = ["--state-root", account.stateRoot, "--setup-provider-tls", "--tls-days", String(request.days)]
            for ip in request.serverIPs { arguments += ["--tls-server-ip", ip] }
            for name in request.serverDNS { arguments += ["--tls-server-dns", name] }
            if request.replace { arguments.append("--tls-replace") }
            let outcome = try run(account, .accessd, arguments, .none)
            guard outcome.code == 0 else { throw refusal(.accessd, "--setup-provider-tls", outcome.code) }
            let fields = try result(outcome, "--setup-provider-tls")
            guard let ca = fields["server_ca_der"]?.string, Data(base64Encoded: ca) != nil,
                  let leaf = fields["server_leaf_sha256"]?.string, CredentialRules.isFingerprint(leaf),
                  let companion = fields["companion_ca"]?.string, ["created", "kept"].contains(companion) else {
                throw InstallError("vaultwarden-accessd --setup-provider-tls printed an unexpected result")
            }
            try checkStateFiles(["provider-cert.pem", "provider-key.pem", "companion-ca.pem"])
            return .object([("tls", .string(request.replace ? "replaced" : "created")), ("server_ca_der", .string(ca)),
                            ("server_leaf_sha256", .string(leaf)), ("companion_ca", .string(companion))])
        }
    }

    public func backendInstall(_ request: BackendInstallRequest) throws -> JSON {
        try host.withLock {
            let account = try stoppedProvider(.backendInstall)
            try host.removeStaged(Self.backendStaging)
            let arguments = ["setup", "backend-json", "--out", "\(account.stateRoot)/\(Self.backendStaging)",
                             "--cli-config", "/dev/stdin", "--kdf", "pbkdf2", "--kdf-iterations", String(request.kdfIterations)]
            let outcome = try run(account, .cli, arguments, .bytes(Data(request.cliConfig.encoded(sortKeys: true).utf8)))
            guard outcome.code == 0 else {
                try? host.removeStaged(Self.backendStaging)
                throw InstallError("vw-access setup backend-json refused the fields (exit \(outcome.code))", refusal: .invalidRequest)
            }
            let staged = try host.readStateFile(Self.backendStaging)
            if let existing = try host.readStateFile("backend.json") {
                try? host.removeStaged(Self.backendStaging)
                guard existing == staged else {
                    throw InstallError("state/backend.json already exists with other fields; nothing replaced", refusal: .exists)
                }
                return .object([("backend", .string("unchanged"))])
            }
            try host.installStateFile(staged: Self.backendStaging, as: "backend.json")
            try checkStateFiles(["backend.json"])
            return .object([("backend", .string("installed"))])
        }
    }

    public func secretStore(_ secret: SecretChannel) throws -> JSON {
        try host.withLock {
            let account = try stoppedProvider(.secretStore)
            let outcome = try run(account, .accessd, ["--state-root", account.stateRoot, "--store-bootstrap-secret"],
                                  .descriptor(secret.fileDescriptor))
            guard outcome.code == 0 else { throw InstallError("vaultwarden-accessd --store-bootstrap-secret exited \(outcome.code)") }
            let problems = host.secretProblems()
            try require(problems.isEmpty, "the stored secret record: " + problems.joined(separator: "; "))
            return .object([("secret", .string("stored")), ("record", .string(CredentialRules.bootstrapRecord))])
        }
    }

    public func companionEnroll(_ request: CompanionEnrollRequest) throws -> JSON {
        try host.withLock {
            let account = try stoppedProvider(.companionEnroll)
            let mode = "--companion-issue-and-enroll"
            let outcome = try run(account, .accessd, ["--state-root", account.stateRoot, mode, "--companion-label", request.label],
                                  .bytes(request.csrDER))
            guard outcome.code == 0 else { throw refusal(.accessd, mode, outcome.code) }
            let fields = try result(outcome, mode)
            guard let certificate = fields["certificate_der"]?.string, let der = Data(base64Encoded: certificate),
                  let fingerprint = fields["fingerprint_sha256"]?.string, sha256(der) == fingerprint else {
                throw InstallError("vaultwarden-accessd \(mode) printed an unexpected result")
            }
            return .object([("certificate_der", .string(certificate)), ("fingerprint_sha256", .string(fingerprint)),
                            ("administrator", .bool(false))])
        }
    }

    public func companionGrantAdmin(fingerprint: String) throws -> JSON {
        try host.withLock {
            let account = try stoppedProvider(.companionGrantAdmin)
            let listed = try run(account, .accessd, ["--state-root", account.stateRoot, "--companion-list"], .none)
            guard listed.code == 0, let entries = (try? JSONReader.parse(listed.stdout))?.array else {
                throw InstallError("vaultwarden-accessd --companion-list exited \(listed.code)")
            }
            let enrolled = entries.contains { $0.pairs?.first(where: { $0.0 == "fingerprint" })?.1 == .string(fingerprint) }
            try require(enrolled, "no enrolled companion has that fingerprint (companion.enroll first)", .invalidRequest)
            let granted = try run(account, .accessd, ["--state-root", account.stateRoot, "--companion-grant-admin", fingerprint], .none)
            guard granted.code == 0 else { throw InstallError("vaultwarden-accessd --companion-grant-admin exited \(granted.code)") }
            return .object([("fingerprint_sha256", .string(fingerprint)), ("administrator", .bool(true))])
        }
    }
}

extension BackendInstallRequest {
    /// The `--cli-config` document `vw-access setup backend-json` reads on stdin.
    var cliConfig: JSON {
        var pairs: [(String, JSON)] = [("server", .string(server)), ("email", .string(email)), ("client_id", .string(clientID)),
                                       ("encrypted_key", .string(encryptedKey)), ("kdf_iterations", .int(kdfIterations))]
        if let encryptedPrivateKey { pairs.append(("encrypted_private_key", .string(encryptedPrivateKey))) }
        if let orgKeys {
            pairs.append(("org_keys", .object(orgKeys.sorted { $0.key < $1.key }.map { ($0.key, .string($0.value)) })))
        }
        return .object(pairs)
    }
}

extension SetupEngine {
    var credentials: CredentialVerbs {
        CredentialVerbs(host: InstallerCredentialHost(installer: installer()), runner: environment.provider)
    }

    public func tlsCreate(_ request: TLSCreateRequest) throws -> JSON { try credentials.tlsCreate(request) }
    public func backendInstall(_ request: BackendInstallRequest) throws -> JSON { try credentials.backendInstall(request) }
    public func secretStore(_ secret: SecretChannel) throws -> JSON { try credentials.secretStore(secret) }
    public func companionEnroll(_ request: CompanionEnrollRequest) throws -> JSON { try credentials.companionEnroll(request) }
    public func companionGrantAdmin(fingerprint: String) throws -> JSON { try credentials.companionGrantAdmin(fingerprint: fingerprint) }
}
