import Foundation
import SetupHelperCore

/// launchd starts the helper on demand for its Mach service; it exits after
/// `HelperProtocol.idleExitSeconds` with no open connection (§4.2).
final class XPCServer: NSObject, NSXPCListenerDelegate {
    private let listener = NSXPCListener(machServiceName: HelperProtocol.machServiceName)
    private let service: HelperService
    private let idle = IdleExit()

    private init(service: HelperService) {
        self.service = service
    }

    static func run() -> Never {
        let log = OSLogSink()
        let tampered = Rights.tampered(in: SecRightsDatabase())
        if !tampered.isEmpty {
            log.note("rights_tampered: \(tampered.map(\.rawValue).joined(separator: ", ")); guarded verbs are refused")
        }
        let service = HelperService(helperVersion: HelperInfo.version, rightsIntact: tampered.isEmpty,
                                    authorizer: SecAuthorizer(), probe: FileSystemProbe(), log: log,
                                    engine: SetupEngine(.system(version: HelperInfo.version)))
        let server = XPCServer(service: service)
        // The system checks every peer's audit token against the requirement before
        // the delegate sees the connection (§5.1 step 1, macOS 13+).
        server.listener.setConnectionCodeSigningRequirement(CallerRequirement.text)
        server.listener.delegate = server
        server.listener.resume()
        server.idle.arm()
        dispatchMain()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        let session = service.session(verifier: SecCallerVerifier(connection: connection))
        connection.exportedInterface = XPCInterface.make()
        connection.exportedObject = ExportedHelper(session: session, connection: connection)
        idle.opened()
        connection.invalidationHandler = { [idle] in idle.closed() }
        connection.resume()
        return true
    }
}

/// The exported object. Calls run off the connection's queue so a second call on
/// the same connection meets the session's `busy` refusal instead of waiting.
final class ExportedHelper: NSObject, VWSetupHelper {
    private let session: ConnectionSession
    private weak var connection: NSXPCConnection?

    init(session: ConnectionSession, connection: NSXPCConnection) {
        self.session = session
        self.connection = connection
    }

    func hello(reply: @escaping (String, Int, String) -> Void) {
        switch session.hello() {
        case .success(let hello): reply(hello.helperVersion, hello.protocolVersion, hello.minCompanionVersion)
        case .failure: connection?.invalidate()
        }
    }

    func call(verb: String, request: Data, authorization: Data, secret: FileHandle?,
              reply: @escaping (Data, String?) -> Void) {
        let channel = secret.map(FileHandleChannel.init)
        DispatchQueue.global(qos: .userInitiated).async { [session, weak connection] in
            let result = session.call(verb: verb, request: request, authorization: authorization, secret: channel)
            reply(result.body, result.refusal?.rawValue)
            if result.invalidate { connection?.invalidate() }
        }
    }
}

/// The companion's pipe: handed to the provider as its stdin (`secret.store`),
/// never read here, closed after the call.
final class FileHandleChannel: SecretChannel {
    private let handle: FileHandle
    init(_ handle: FileHandle) { self.handle = handle }
    var fileDescriptor: Int32 { handle.fileDescriptor }
    func close() { try? handle.close() }
}

/// The CLI's own stdin (a terminal or a pipe), passed to the provider unread; the
/// process keeps it open.
final class StandardInputChannel: SecretChannel {
    var fileDescriptor: Int32 { STDIN_FILENO }
    func close() {}
}

/// Exits the process once no connection has been open for the idle period.
final class IdleExit {
    private let queue = DispatchQueue(label: "vw-setup-helper.idle")
    private var open = 0
    private var generation = 0

    func arm() { queue.async { self.schedule() } }
    func opened() { queue.async { self.open += 1; self.generation += 1 } }
    func closed() { queue.async { self.open -= 1; self.schedule() } }

    private func schedule() {
        guard open == 0 else { return }
        generation += 1
        let armed = generation
        queue.asyncAfter(deadline: .now() + HelperProtocol.idleExitSeconds) {
            if self.open == 0 && self.generation == armed { exit(0) }
        }
    }
}
