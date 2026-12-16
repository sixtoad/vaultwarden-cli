import Cocoa
import FlutterMacOS
import Security

/// The guided setup's native side (#107 P5, design §5, §6, §8, §3.10): the XPC
/// connection to the root setup helper (Mach lookup through the app group, D4),
/// one rightless `AuthorizationRef` per wizard run (D6), the secret pipe, the
/// HTTPS transport of the Rust core's login exchanges, and the Keychain key.
/// Presentation, order and policy live in Flutter and Rust; refusals cross the
/// channel as their class only.
@MainActor final class SetupHelperBridge {
    private let channel: FlutterMethodChannel
    private let settings = ProviderSettings()
    private var connection: NSXPCConnection?
    private var authorization: AuthorizationRef?
    /// Pipe tokens to read ends; a read end is handed over once and then closed here.
    private var pipes: [Int: FileHandle] = [:]
    private var nextPipe = 1
    private var calling = false

    init(messenger: FlutterBinaryMessenger) {
        channel = FlutterMethodChannel(name: "dev.vaultwarden.companionSlice/setup", binaryMessenger: messenger)
        channel.setMethodCallHandler { [weak self] call, result in
            guard let self else { result(FlutterError(code: "internal", message: nil, details: nil)); return }
            Task { @MainActor in await self.handle(call, result: result) }
        }
    }

    private func refuse(_ result: FlutterResult, _ code: String) {
        result(FlutterError(code: code, message: nil, details: nil))
    }

    private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) async {
        switch call.method {
        case "environment": result(environment())
        case "hello": await hello(result)
        case "call": await helperCall(call.arguments, result)
        case "openSecretPipe": openPipe(result)
        case "fetch": await fetch(call.arguments, result)
        case "createKey":
            let tag = SetupIdentity.newTag()
            do { result(["tag": tag, "publicKey": FlutterStandardTypedData(bytes: try SetupIdentity.createKey(tag: tag))]) }
            catch { refuse(result, "keychain") }
        case "sign":
            guard let map = call.arguments as? [String: Any], Set(map.keys) == ["tag", "message"],
                  let tag = map["tag"] as? String, let message = map["message"] as? FlutterStandardTypedData else {
                return refuse(result, "invalid_request")
            }
            do { result(FlutterStandardTypedData(bytes: try SetupIdentity.sign(tag: tag, message: message.data))) }
            catch { refuse(result, "keychain") }
        case "installIdentity": installIdentity(call.arguments, result)
        case "deleteKey":
            if let tag = call.arguments as? String { SetupIdentity.delete(tag: tag) }
            result(nil)
        case "openReleasePage":
            NSWorkspace.shared.open(SetupWire.releasePage)
            result(nil)
        case "endSession":
            endSession()
            result(nil)
        default: result(FlutterMethodNotImplemented)
        }
    }

    private func environment() -> [String: Any] {
        var info = utsname()
        uname(&info)
        let machine = withUnsafeBytes(of: &info.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        return ["arm64": machine == "arm64", "macosMajor": ProcessInfo.processInfo.operatingSystemVersion.majorVersion,
                "companionVersion": version]
    }

    // MARK: XPC

    private func proxy(_ failure: @escaping @Sendable () -> Void) -> VWSetupHelper? {
        if connection == nil {
            // A LaunchDaemon in the system domain: `.privileged`.
            let next = NSXPCConnection(machServiceName: SetupWire.machServiceName, options: .privileged)
            next.remoteObjectInterface = NSXPCInterface(with: VWSetupHelper.self)
            next.invalidationHandler = { [weak self] in Task { @MainActor in self?.connection = nil } }
            next.resume()
            connection = next
        }
        return connection?.remoteObjectProxyWithErrorHandler { _ in failure() } as? VWSetupHelper
    }

    /// `hello`: a missing helper, one turned off in Login Items, a sandbox-denied
    /// lookup and a refused caller all end the same way (invalidation without a
    /// reply), so all of them are `helper_missing` and lead to the fallback (§9).
    private func hello(_ result: @escaping FlutterResult) async {
        let once = SetupOnce(result)
        guard let proxy = proxy({ Task { @MainActor in once.fail("helper_missing") } }) else {
            return once.fail("helper_missing")
        }
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 15_000_000_000)
            once.fail("helper_missing")
        }
        let companion = environment()["companionVersion"] as? String ?? ""
        proxy.hello { helper, protocolVersion, minimum in
            Task { @MainActor in
                switch SetupHello.evaluate(protocolVersion: protocolVersion, minimumCompanion: minimum, companion: companion) {
                case .ok: once.succeed(["helperVersion": helper, "protocolVersion": protocolVersion,
                                        "minCompanionVersion": minimum])
                case let refusal: once.fail(refusal.rawValue)
                }
            }
        }
    }

    private func externalForm() -> Data? {
        if authorization == nil {
            // No rights, no prompt (§6.1): the helper asks authd for each verb's right.
            var reference: AuthorizationRef?
            guard AuthorizationCreate(nil, nil, [], &reference) == errAuthorizationSuccess else { return nil }
            authorization = reference
        }
        guard let authorization else { return nil }
        var form = AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(authorization, &form) == errAuthorizationSuccess else { return nil }
        return withUnsafeBytes(of: &form) { Data($0) }
    }

    private func helperCall(_ arguments: Any?, _ result: @escaping FlutterResult) async {
        guard let call = SetupCallArguments(arguments) else { return refuse(result, "invalid_request") }
        guard !calling else { return refuse(result, "busy") }
        var secret: FileHandle?
        if let token = call.pipe {
            guard let handle = pipes.removeValue(forKey: token) else { return refuse(result, "invalid_request") }
            secret = handle
        }
        guard let form = externalForm() else {
            try? secret?.close()
            return refuse(result, "internal")
        }
        calling = true
        let once = SetupOnce(result) { [weak self] in
            try? secret?.close()
            self?.calling = false
        }
        guard let proxy = proxy({ Task { @MainActor in once.fail("helper_missing") } }) else {
            return once.fail("helper_missing")
        }
        proxy.call(verb: call.verb, request: call.request, authorization: form, secret: secret) { body, refusal in
            Task { @MainActor in
                if let refusal = SetupWire.refusal(refusal) { return once.fail(refusal) }
                guard body.count <= SetupWire.maxReplyBytes, (try? JSONSerialization.jsonObject(with: body)) is [String: Any] else {
                    return once.fail("internal")
                }
                once.succeed(String(decoding: body, as: UTF8.self))
            }
        }
    }

    /// A pipe for `secret.store`: the write end goes to the Rust core, which
    /// writes one line and closes it; the read end goes to the helper.
    private func openPipe(_ result: FlutterResult) {
        guard pipes.count < 4 else { return refuse(result, "busy") }
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { return refuse(result, "internal") }
        _ = fcntl(fds[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(fds[1], F_SETFD, FD_CLOEXEC)
        let token = nextPipe
        nextPipe += 1
        pipes[token] = FileHandle(fileDescriptor: fds[0], closeOnDealloc: true)
        result(["pipe": token, "fd": Int(fds[1])])
    }

    private func endSession() {
        for handle in pipes.values { try? handle.close() }
        pipes.removeAll()
        connection?.invalidate()
        connection = nil
        if let authorization { AuthorizationFree(authorization, [.destroyRights]) }
        authorization = nil
    }

    // MARK: HTTPS for the Rust core's login exchanges

    private func fetch(_ arguments: Any?, _ result: @escaping FlutterResult) async {
        var map = arguments as? [String: Any]
        if let body = map?["body"] as? FlutterStandardTypedData { map?["body"] = body.data }
        guard let exchange = SetupFetch(map) else { return refuse(result, "invalid_request") }
        var request = URLRequest(url: exchange.url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 30)
        request.httpMethod = exchange.method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if !exchange.authorization.isEmpty { request.setValue(exchange.authorization, forHTTPHeaderField: "Authorization") }
        if exchange.method == "POST" {
            request.setValue(exchange.contentType, forHTTPHeaderField: "Content-Type")
            request.httpBody = exchange.body
        }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
        let session = URLSession(configuration: configuration, delegate: SetupNoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse, data.count <= SetupWire.maxReplyBytes else {
                return refuse(result, "network")
            }
            result(["status": http.statusCode, "body": FlutterStandardTypedData(bytes: data)])
        } catch {
            refuse(result, "network")
        }
    }

    // MARK: Keychain identity and configuration

    private func installIdentity(_ arguments: Any?, _ result: FlutterResult) {
        guard let map = arguments as? [String: Any], Set(map.keys) == ["tag", "certificate", "serverCA", "pin"],
              let tag = map["tag"] as? String,
              let certificate = map["certificate"] as? FlutterStandardTypedData,
              let ca = map["serverCA"] as? FlutterStandardTypedData,
              let pin = map["pin"] as? String, validHex(pin, count: 64) else { return refuse(result, "invalid_request") }
        do {
            let reference = try SetupIdentity.install(tag: tag, certificate: certificate.data)
            try settings.installGenerated(endpoint: SetupWire.providerEndpoint, ca: ca.data, pin: pin,
                                          identityReference: reference)
            result(try settings.metadata())
        } catch is SetupIdentityError {
            refuse(result, "keychain")
        } catch let error as ProviderSettingsError {
            refuse(result, error.code)
        } catch {
            // A configuration with an unresolved request, or a CA the system cannot read.
            refuse(result, "configuration")
        }
    }
}

/// Completes a Flutter result exactly once (a reply, an XPC error or a timeout).
@MainActor final class SetupOnce {
    private var result: FlutterResult?
    private let cleanup: (() -> Void)?

    init(_ result: @escaping FlutterResult, cleanup: (() -> Void)? = nil) {
        self.result = result
        self.cleanup = cleanup
    }

    func succeed(_ value: Any) { finish(value) }
    func fail(_ code: String) { finish(FlutterError(code: code, message: nil, details: nil)) }

    private func finish(_ value: Any) {
        guard let result else { return }
        self.result = nil
        cleanup?()
        result(value)
    }
}

/// The login never follows a redirect: a redirected token request is a failure.
private final class SetupNoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
