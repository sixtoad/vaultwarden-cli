import Foundation
import SetupHelperCore

/// `--pkg-postinstall`: registers the rights and reads them back (design §6.2), then
/// upgrades an installed provider to this pkg's version (§3.1 step 4) and prunes old
/// helper versions (§3.5). The pkg's shell postinstall has already verified the
/// helper's own tree (root-owned, no group/other write, no ACL) before it runs this
/// binary. Exit 0: done; 1: the rights were not registered (nothing else ran);
/// 3: the rights are registered but the provider upgrade did not complete.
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
        let engine = SetupEngine(.system(version: HelperInfo.version), out: { print("  \($0)") })
        var code: Int32 = 0
        do {
            switch try engine.postinstallUpgrade() {
            case .noInstallation:
                print("provider: not installed yet; the companion's guided setup (or `sudo vw-setup-helper provider.setup`) creates it")
            case .current(let version):
                print("provider: \(version) is already the active version; nothing was stopped or started")
            case .upgraded(let from, let to):
                print("provider: upgraded \(from) -> \(to) (stopped while switching; programs it released keep running)")
            }
        } catch {
            warn("the provider upgrade did not complete: \(error). Inspect it with `sudo \(Layout.libexec)/current/vw-setup-helper status`")
            code = 3
        }
        do {
            let removed = try engine.pruneHelperVersions()
            if !removed.isEmpty { print("setup helper: removed older versions \(removed.joined(separator: ", "))") }
        } catch {
            warn("pruning old helper versions failed (left in place): \(error)")
        }
        return code
    }

    private static func warn(_ message: String) {
        FileHandle.standardError.write(Data("vw-setup-helper --pkg-postinstall: \(message)\n".utf8))
    }
}
