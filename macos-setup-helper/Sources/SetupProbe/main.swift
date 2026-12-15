import Foundation
import Security
import SetupHelperCore

// vw-setup-probe: the owner's device-check client for the helper (design §11.2
// items 2-4, docs/macos-setup-helper-device-checks.md). It connects to the Mach
// service and prints what comes back; it changes nothing.
//   hello | status | authorize VERB
// `authorize` sends `probeRequests[VERB]` (else `{}`) with a rightless
// AuthorizationRef's external form, so the helper decodes the request, asks authd
// for VERB's right (the prompt) and then runs it; before a provider is installed
// every verb whose request decodes is refused `not_installed` (design §11.2).
let arguments = Array(CommandLine.arguments.dropFirst())
guard let command = arguments.first, ["hello", "status", "authorize"].contains(command),
      command == "authorize" ? arguments.count == 2 : arguments.count == 1 else {
    FileHandle.standardError.write(Data("usage: vw-setup-probe hello | status | authorize VERB\n".utf8))
    exit(64)
}

let connection = NSXPCConnection(machServiceName: HelperProtocol.machServiceName, options: .privileged)
connection.remoteObjectInterface = XPCInterface.make()
let done = DispatchSemaphore(value: 0)
var exitCode: Int32 = 1
connection.invalidationHandler = { print("connection invalidated (lookup failed or the helper refused this caller)"); done.signal() }
connection.resume()
let helper = connection.remoteObjectProxyWithErrorHandler { error in
    print("XPC error: \(error)")
    done.signal()
} as? VWSetupHelper

func externalForm() -> Data {
    var reference: AuthorizationRef?
    var form = AuthorizationExternalForm()
    guard AuthorizationCreate(nil, nil, [], &reference) == errAuthorizationSuccess, let reference,
          AuthorizationMakeExternalForm(reference, &form) == errAuthorizationSuccess else {
        print("AuthorizationCreate/MakeExternalForm failed in this process")
        exit(1)
    }
    return withUnsafeBytes(of: &form) { Data($0) }
}

switch command {
case "hello":
    helper?.hello { version, protocolVersion, minimum in
        print("helper \(version), protocol \(protocolVersion), minimum companion \(minimum)")
        exitCode = 0
        done.signal()
    }
default:
    let verb = command == "status" ? "status" : arguments[1]
    // Requests that pass the P4 schemas (a `{}` is refused before any prompt) and
    // change nothing on a Mac with no provider installed.
    let probeRequests = [
        "tls.create": #"{"server_ips": ["127.0.0.1"], "server_dns": [], "days": 397, "replace": false}"#,
        "companion.grant-admin": #"{"fingerprint_sha256": "\#(String(repeating: "0", count: 64))"}"#,
    ]
    let form = command == "status" ? Data() : externalForm()
    helper?.call(verb: verb, request: Data((probeRequests[verb] ?? "{}").utf8), authorization: form, secret: nil) { body, refusal in
        print(refusal.map { "refused: \($0)" } ?? String(decoding: body, as: UTF8.self))
        exitCode = refusal == nil ? 0 : 2
        done.signal()
    }
}
if done.wait(timeout: .now() + 300) == .timedOut { print("no reply within 300 s") }
exit(exitCode)
