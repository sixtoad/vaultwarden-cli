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
    /// "booted_out", "not_loaded", or "kept" (not booted out: its plist is retained, or bootout failed).
    public var launchd: String
    /// "removed", "absent", "retained" (other bytes, not a regular file) or "kept" (an earlier step failed).
    public var plist: String
    public var forgotten: [String]
    public var retained: [String]

    public init(launchd: String = "not_loaded", plist: String = "absent", forgotten: [String] = [], retained: [String] = []) {
        self.launchd = launchd
        self.plist = plist
        self.forgotten = forgotten
        self.retained = retained
    }

    public var json: JSON {
        .object([("launchd", .string(launchd)), ("plist", .string(plist)),
                 ("pkg_receipts_forgotten", .strings(forgotten)), ("retained", .strings(retained)),
                 ("left_in_place", .strings(SetupHelperPackage.leftInPlace))])
    }
}

extension Installer {
    /// §3.5: check the helper's LaunchDaemon plist, boot the helper out, remove the plist,
    /// then `pkgutil --forget` both components. Every step that cannot be done is
    /// retained, never thrown: the provider part is already done and its summary must
    /// still be printed, and nothing later runs once something is retained, so the
    /// removal can be re-run once it is reviewed. A plist this package did not write
    /// keeps the helper loaded and both receipts. The helper's own binaries and the
    /// installer copy are not removed (this process runs from them).
    public func removeSetupHelper() -> SetupHelperRemoval {
        out("Removing the setup helper (\(HelperProtocol.launchdLabel)) and the package receipts")
        var removal = SetupHelperRemoval()
        defer {
            for item in removal.retained { out("  retained: \(item)") }
            out("  left in place: \(SetupHelperPackage.leftInPlace.joined(separator: " and ")) (the helper running now and the "
                + "installer copy); remove them by hand when nothing else needs them (docs/desktop-installation.md)")
        }
        // 1. The plist first: a foreign one keeps the helper loaded and the receipts.
        var path = ""
        var present = false
        do {
            path = try fs(SetupHelperPackage.plistPath)
            try checkAncestors(SetupHelperPackage.plistPath)
            if lstatInfo(path) != nil {
                guard isRegularFile(path), try readSmall(path) == Data(SetupHelperPackage.plist.utf8) else {
                    removal.plist = "retained"
                    removal.launchd = "kept"
                    removal.retained.append("\(SetupHelperPackage.plistPath) (not written by this package)")
                    return removal
                }
                present = true
            } else {
                out("  \(SetupHelperPackage.plistPath) is already absent")
            }
        } catch {
            removal.plist = "kept"
            removal.launchd = "kept"
            removal.retained.append("\(SetupHelperPackage.plistPath) (\(error))")
            return removal
        }
        // 2. Boot the helper out, and check it is gone as the provider's stop() does.
        do {
            if try helperLoaded() {
                let result = try tool(.launchctl, ["bootout", SetupHelperPackage.service], mutating: true, check: false)
                if try helperLoaded() {
                    removal.launchd = "kept"
                    if present { removal.plist = "kept" }
                    removal.retained.append("\(SetupHelperPackage.service) is still loaded after bootout (exit \(result.code): "
                        + "\(String(result.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(300))))")
                    return removal
                }
                removal.launchd = "booted_out"
            } else {
                out("  \(SetupHelperPackage.service) is not loaded")
            }
        } catch {
            removal.launchd = "kept"
            if present { removal.plist = "kept" }
            removal.retained.append("\(SetupHelperPackage.service) (\(error))")
            return removal
        }
        // 3. The plist.
        if present {
            do {
                try act("remove \(SetupHelperPackage.plistPath)") { try posix(unlink(path), "unlink \(path)") }
                removal.plist = "removed"
            } catch {
                removal.plist = "kept"
                removal.retained.append("\(SetupHelperPackage.plistPath) (\(error))")
                return removal
            }
        }
        // 4. The receipts. Only "no such receipt" counts as absent; any other failure is retained.
        let volume = root.isEmpty ? "/" : root
        for identifier in SetupHelperPackage.identifiers {
            do {
                let info = try tool(.pkgutil, ["--volume", volume, "--pkg-info", identifier], mutating: false, check: false)
                if info.code != 0 {
                    if info.code == 1 && info.stderr.contains("No receipt for") {
                        out("  no package receipt for \(identifier)")
                    } else {
                        removal.retained.append("package receipt \(identifier) (pkgutil --pkg-info failed, exit \(info.code): "
                            + "\(String(info.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(300))))")
                    }
                    continue
                }
                let forget = try tool(.pkgutil, ["--volume", volume, "--forget", identifier], mutating: true, check: false)
                if forget.code == 0 {
                    removal.forgotten.append(identifier)
                } else {
                    removal.retained.append("package receipt \(identifier) (pkgutil --forget failed, exit \(forget.code): "
                        + "\(String(forget.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(300))))")
                }
            } catch {
                removal.retained.append("package receipt \(identifier) (\(error))")
            }
        }
        return removal
    }

    func helperLoaded() throws -> Bool {
        try tool(.launchctl, ["print", SetupHelperPackage.service], mutating: false, check: false).code == 0
    }
}
