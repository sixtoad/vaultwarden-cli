import Foundation
import SetupHelperCore

// installer-parity-driver ROOT TOOLS VERSION PROVIDER-UUID VERB [OPERATOR-UID]
// VERB: provider.setup | operator.add | service.start | service.stop | status | postinstall
// Prints the verb's JSON result on stdout (progress on stderr); a refusal prints
// `refused <class>: <message>` on stderr and exits 2. Test-only (Package.swift).
let arguments = Array(CommandLine.arguments.dropFirst())
guard arguments.count >= 5 else {
    FileHandle.standardError.write(Data("usage: ROOT TOOLS VERSION PROVIDER-UUID VERB [OPERATOR-UID]\n".utf8))
    exit(64)
}
let (root, tools, version, uuid, verb) = (arguments[0], arguments[1], arguments[2], arguments[3], arguments[4])
let operatorUID = arguments.count > 5 ? Int(arguments[5]) ?? -1 : 501
var environment = InstallEnvironment(root: root, tools: ProcessToolRunner.fakes(in: tools), version: version,
                                     trustedOwners: [0, getuid()], random: { uuid })
environment.startWait = 0
let engine = SetupEngine(environment, out: { FileHandle.standardError.write(Data(($0 + "\n").utf8)) })
do {
    let result: JSON
    switch verb {
    case "provider.setup": result = try engine.providerSetup(operatorUID: operatorUID)
    case "operator.add": result = try engine.operatorAdd(callerUID: operatorUID)
    case "service.start": result = try engine.serviceStart()
    case "service.stop": result = try engine.serviceStop()
    case "status": result = engine.status()
    case "postinstall":
        switch try engine.postinstallUpgrade() {
        case .noInstallation: result = .object([("upgrade", .string("none"))])
        case .current(let version): result = .object([("upgrade", .string("current")), ("version", .string(version))])
        case .upgraded(let from, let to): result = .object([("upgrade", .string("switched")), ("from", .string(from)), ("to", .string(to))])
        }
    default:
        FileHandle.standardError.write(Data("unknown verb \(verb)\n".utf8))
        exit(64)
    }
    print(result.encoded(sortKeys: true))
} catch let error as InstallError {
    FileHandle.standardError.write(Data("refused \(error.refusal.rawValue): \(error.message)\n".utf8))
    exit(2)
} catch {
    FileHandle.standardError.write(Data("refused internal: \(error)\n".utf8))
    exit(2)
}
