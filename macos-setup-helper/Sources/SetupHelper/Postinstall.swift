import Foundation
import SetupHelperCore

/// `--pkg-postinstall`: registers the rights, then reads them back (design §6.2). The pkg's
/// shell postinstall has already verified the helper's own tree (root-owned, no
/// group/other write, no ACL) before it runs this binary.
enum Postinstall {
    static func run() -> Int32 {
        guard getuid() == 0, geteuid() == 0 else {
            warn("must run as root (it is the pkg's postinstall step)")
            return 1
        }
        let database = SecRightsDatabase()
        do {
            try Rights.register(in: database)
        } catch {
            warn("registering the Authorization rights failed: \(error)")
            return 1
        }
        // A read-back that differs only warns: the helper refuses every guarded verb
        // `rights_tampered` when it starts, which is the safe side, and the
        // install itself stays usable for `hello`/`status` and the device checks.
        let tampered = Rights.tampered(in: database)
        if !tampered.isEmpty {
            warn("the rights read back differ from the built-in ones (guarded verbs will refuse rights_tampered): "
                 + tampered.map(\.rawValue).joined(separator: ", "))
        }
        print("vw-setup-helper \(HelperInfo.version): registered \(Right.allCases.count) Authorization rights")
        return 0
    }

    private static func warn(_ message: String) {
        FileHandle.standardError.write(Data("vw-setup-helper --pkg-postinstall: \(message)\n".utf8))
    }
}
