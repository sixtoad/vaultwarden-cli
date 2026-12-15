import Foundation

/// The CLI mode (§9, D9): the same verbs as XPC, for the copyable fallback commands.
///   sudo vw-setup-helper provider.setup
///   sudo vw-setup-helper operator.add
///   sudo vw-setup-helper service.start
///   sudo vw-setup-helper service.stop --acknowledge-active-work
///   sudo vw-setup-helper tls.create | backend.install | secret.store | companion.enroll |
///        companion.grant-admin  (P4; flags in `CLIRequests`)
///   [sudo] vw-setup-helper status
/// Under sudo the operator is `SUDO_UID` and the Authorization step is skipped: sudo
/// was the authorization. Progress goes to stdout, the JSON result last; a refusal
/// prints its class and the installer's message to stderr and exits 2.
public enum CLI {
    public static let exitRefused: Int32 = 2
    public static let exitUsage: Int32 = 64

    public struct Context {
        public var effectiveUID: UInt32
        public var realUID: UInt32
        public var sudoUID: String?
        public var engine: VerbEngine
        public var stdout: (String) -> Void
        public var stderr: (String) -> Void
        /// `secret.store`'s input: the CLI's own stdin, handed to the provider unread.
        public var secretInput: SecretChannel?

        public init(effectiveUID: UInt32, realUID: UInt32, sudoUID: String?, engine: VerbEngine,
                    stdout: @escaping (String) -> Void, stderr: @escaping (String) -> Void,
                    secretInput: SecretChannel? = nil) {
            self.effectiveUID = effectiveUID
            self.realUID = realUID
            self.sudoUID = sudoUID
            self.engine = engine
            self.stdout = stdout
            self.stderr = stderr
            self.secretInput = secretInput
        }
    }

    public static let usage = """
        usage: vw-setup-helper --xpc | --pkg-postinstall | --version
               vw-setup-helper status
               sudo vw-setup-helper provider.setup | operator.add | service.start
               sudo vw-setup-helper service.stop --acknowledge-active-work
        """ + "\n" + CLIRequests.usage

    /// nil when `arguments` is not a CLI verb (the caller then prints the usage).
    public static func verb(_ arguments: [String]) -> Verb? {
        guard let first = arguments.first, let verb = Verb(rawValue: first) else { return nil }
        return verb
    }

    public static func run(_ arguments: [String], _ context: Context) -> Int32 {
        guard let verb = verb(arguments) else {
            context.stderr(usage)
            return exitUsage
        }
        let flags = Array(arguments.dropFirst())
        var request: VerbRequest?
        if CLIRequests.takesFlags(verb) {
            switch CLIRequests.request(verb, flags) {
            case .failure(let usage):
                context.stderr("vw-setup-helper: \(usage.message)")
                return exitUsage
            case .success(let value): request = value
            }
        } else {
            let expected = verb == .serviceStop ? ["--acknowledge-active-work"] : []
            guard flags == expected else {
                context.stderr(verb == .serviceStop
                    ? "vw-setup-helper: service.stop closes admission and boots the provider out; notify the execution owner of "
                        + "active work (the provider never cancels or kills consumers), then pass --acknowledge-active-work"
                    : "vw-setup-helper: \(verb.rawValue) takes no options")
                return exitUsage
            }
        }
        if verb == .status { return status(context) }
        guard Verb.implemented.contains(verb) else { return refuse(context, .notImplemented, "\(verb.rawValue) arrives with a later helper") }
        guard context.effectiveUID == 0, context.realUID == 0 else {
            return refuse(context, .denied, "\(verb.rawValue) must run as root: sudo \(Layout.libexec)/current/vw-setup-helper \(verb.rawValue)")
        }
        guard let text = context.sudoUID, !text.isEmpty, text.allSatisfy(PlanRules.isDigit), let uid = Int(text), uid > 0 else {
            return refuse(context, .operatorMismatch,
                          "run it with sudo from the operator's own account: the operator is the account that ran sudo (SUDO_UID)")
        }
        do {
            let result: JSON
            switch (verb, request) {
            case (.providerSetup, _): result = try context.engine.providerSetup(operatorUID: uid)
            case (.operatorAdd, _): result = try context.engine.operatorAdd(callerUID: uid)
            case (.serviceStart, _): result = try context.engine.serviceStart()
            case (.serviceStop, _): result = try context.engine.serviceStop()
            case (.tlsCreate, .tlsCreate(let value)?): result = try context.engine.tlsCreate(value)
            case (.backendInstall, .backendInstall(let value)?): result = try context.engine.backendInstall(value)
            case (.secretStore, _):
                guard let secret = context.secretInput else { return refuse(context, .internal, "no standard input to hand over") }
                result = try context.engine.secretStore(secret)
            case (.companionEnroll, .companionEnroll(let value)?): result = try context.engine.companionEnroll(value)
            case (.companionGrantAdmin, .companionGrantAdmin(let fingerprint)?):
                result = try context.engine.companionGrantAdmin(fingerprint: fingerprint)
            default: return refuse(context, .internal, verb.rawValue)
            }
            context.stdout(result.encoded(sortKeys: true))
            return 0
        } catch let error as InstallError {
            return refuse(context, error.refusal, error.message)
        } catch {
            return refuse(context, .internal, "\(error)")
        }
    }

    static func status(_ context: Context) -> Int32 {
        let report = context.engine.status()
        context.stdout(report.encoded(sortKeys: true))
        let installed = report["receipt"] == .string("present") && report["receipt_status"] == .string("installed")
        return installed && (report["problems"]?.array?.isEmpty ?? false) ? 0 : 1
    }

    static func refuse(_ context: Context, _ refusal: Refusal, _ message: String) -> Int32 {
        context.stderr("vw-setup-helper: \(refusal.rawValue): \(message)")
        return exitRefused
    }
}
