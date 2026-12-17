import Foundation

/// What the setup helper's pkg placed outside the provider's receipt (§3.1, §3.7):
/// the helper's LaunchDaemon and the two component receipts. `uninstall` removes the
/// LaunchDaemon and forgets the receipts after a complete provider removal (§3.5, P6).
public enum SetupHelperPackage {
    /// The two components of vaultwarden-access-<V>.pkg (`scripts/macos-provider-pkg.py`
    /// `IDENTIFIER`, `HELPER_IDENTIFIER`); both are forgotten.
    public static let identifiers = ["com.cantolla.vaultwarden-access.pkg", "com.cantolla.vaultwarden-access.setup-helper.pkg"]
    public static let plistPath = "\(Layout.launchDaemons)/\(HelperProtocol.launchdLabel).plist"
    public static let service = "system/\(HelperProtocol.launchdLabel)"
    /// Left in place: the helper that runs this removal and the pkg's installer copy.
    public static let leftInPlace = [Layout.libexec, Layout.pkgInstallerCopy]

    /// `packaging/macos/pkg/helper/<label>.plist`, compiled in like `Templates`: only a
    /// file with exactly these bytes is removed. A test keeps it equal to the repository's.
    public static let plist = #"""
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- The setup helper's LaunchDaemon (docs/design/macos-setup-helper.md §4.2), a
     payload of vaultwarden-access-<V>.pkg. launchd starts it on demand for its Mach
     service; it exits after 60 s idle. `current` is set by the pkg's postinstall. -->
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.cantolla.vaultwarden-access.setup-helper</string>
    <key>Program</key>
    <string>/Library/VaultwardenAccess/libexec/current/vw-setup-helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/VaultwardenAccess/libexec/current/vw-setup-helper</string>
        <string>--xpc</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>9884BZY594.dev.vaultwarden.companion.setup</key>
        <true/>
    </dict>
    <key>AssociatedBundleIdentifiers</key>
    <array>
        <string>dev.vaultwarden.companionSlice</string>
    </array>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardOutPath</key>
    <string>/dev/null</string>
    <key>StandardErrorPath</key>
    <string>/dev/null</string>
</dict>
</plist>

"""#
}

public struct SetupHelperRemoval: Equatable {
    public var bootedOut: Bool
    /// "removed", "absent" or "retained".
    public var plist: String
    public var forgotten: [String]
    public var retained: [String]

    public var json: JSON {
        .object([("launchd", .string(bootedOut ? "booted_out" : "not_loaded")), ("plist", .string(plist)),
                 ("pkg_receipts_forgotten", .strings(forgotten)), ("retained", .strings(retained)),
                 ("left_in_place", .strings(SetupHelperPackage.leftInPlace))])
    }
}

extension Installer {
    /// §3.5: boot the helper out, remove its LaunchDaemon plist, then `pkgutil --forget`
    /// both components. A plist this package did not write is retained and the receipts
    /// are kept, so the removal can be re-run once it is reviewed. The helper's own
    /// binaries and the installer copy are not removed (this process runs from them).
    public func removeSetupHelper() throws -> SetupHelperRemoval {
        out("Removing the setup helper (\(HelperProtocol.launchdLabel)) and the package receipts")
        var removal = SetupHelperRemoval(bootedOut: false, plist: "absent", forgotten: [], retained: [])
        if try tool(.launchctl, ["print", SetupHelperPackage.service], mutating: false, check: false).code == 0 {
            try tool(.launchctl, ["bootout", SetupHelperPackage.service], mutating: true)
            removal.bootedOut = true
        } else {
            out("  \(SetupHelperPackage.service) is not loaded")
        }
        let path = try fs(SetupHelperPackage.plistPath)
        try checkAncestors(SetupHelperPackage.plistPath)
        if lstatInfo(path) != nil {
            if isRegularFile(path), try readSmall(path) == Data(SetupHelperPackage.plist.utf8) {
                try act("remove \(SetupHelperPackage.plistPath)") { try posix(unlink(path), "unlink \(path)") }
                removal.plist = "removed"
            } else {
                removal.plist = "retained"
                removal.retained.append("\(SetupHelperPackage.plistPath) (not written by this package)")
            }
        } else {
            out("  \(SetupHelperPackage.plistPath) is already absent")
        }
        if removal.retained.isEmpty {
            let volume = root.isEmpty ? "/" : root
            for identifier in SetupHelperPackage.identifiers {
                if try tool(.pkgutil, ["--volume", volume, "--pkg-info", identifier], mutating: false, check: false).code == 0 {
                    try tool(.pkgutil, ["--volume", volume, "--forget", identifier], mutating: true)
                    removal.forgotten.append(identifier)
                } else {
                    out("  no package receipt for \(identifier)")
                }
            }
        }
        for item in removal.retained { out("  retained: \(item)") }
        out("  left in place: \(SetupHelperPackage.leftInPlace.joined(separator: " and ")) (the helper running now and the "
            + "installer copy); remove them by hand when nothing else needs them (docs/desktop-installation.md)")
        return removal
    }
}
