import Foundation
import SetupHelperCore

// vw-setup-helper (docs/design/macos-setup-helper.md, P2-P3).
//   --xpc              launchd's entry: serve the Mach service until idle (§4.2, §5)
//   --pkg-postinstall  the pkg's postinstall, as root: register the Authorization rights
//                      (§6.2), upgrade an installed provider (§3.1 step 4), prune old helpers
//   --version          print CFBundleShortVersionString of the embedded Info.plist
//   <verb> [flags]     the CLI mode of §9 (sudo is the authorization)
//   uninstall | rollback  root maintenance commands, CLI only (§3.5, P6)
let arguments = Array(CommandLine.arguments.dropFirst())
switch arguments {
case ["--xpc"]:
    XPCServer.run()
case ["--pkg-postinstall"]:
    exit(Postinstall.run())
case ["--version"]:
    print(HelperInfo.version)
    exit(0)
default:
    guard CLI.recognizes(arguments) else {
        FileHandle.standardError.write(Data((CLI.usage + "\n").utf8))
        exit(CLI.exitUsage)
    }
    let print: (String) -> Void = { FileHandle.standardOutput.write(Data(($0 + "\n").utf8)) }
    let engine = SetupEngine(.system(version: HelperInfo.version), out: print)
    let context = CLI.Context(effectiveUID: geteuid(), realUID: getuid(), sudoUID: ProcessInfo.processInfo.environment["SUDO_UID"],
                              engine: engine, stdout: print,
                              stderr: { FileHandle.standardError.write(Data(($0 + "\n").utf8)) },
                              secretInput: StandardInputChannel(), maintenance: engine)
    exit(CLI.run(arguments, context))
}
