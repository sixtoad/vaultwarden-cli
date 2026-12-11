import Foundation

enum HelperInfo {
    /// From the Info.plist the build embeds in `__TEXT,__info_plist` (§3.2).
    static var version: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
    }
}
