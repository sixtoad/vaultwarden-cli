import Foundation
import SetupHelperCore

// vw-setup-helper (docs/design/macos-setup-helper.md, P2).
//   --xpc              launchd's entry: serve the Mach service until idle (§4.2, §5)
//   --pkg-postinstall  the pkg's postinstall, as root: register the Authorization rights (§6.2)
//   --version          print CFBundleShortVersionString of the embedded Info.plist
// The CLI verbs of §9 arrive with P3.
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
    FileHandle.standardError.write(Data("usage: vw-setup-helper --xpc | --pkg-postinstall | --version\n".utf8))
    exit(64)
}
