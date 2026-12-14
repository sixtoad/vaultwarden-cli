import Foundation

/// `check_code_trust` (`:88-129`) for what the helper executes or copies as root
/// besides itself: the pkg's provider bundle. Every file and every ancestor up to the
/// root is owned by a trusted owner, not group- or other-writable, carries no ACL
/// and is not a symbolic link. The binaries are verified again by hash and team.
extension Installer {
    func checkCodeTrust(_ destinations: [String], owners: Set<UInt32>) throws {
        var seen = Set<String>()
        for destination in destinations {
            var chain: [String] = []
            var current = destination
            while true {
                chain.append(current)
                if current == "/" { break }
                let parent = (current as NSString).deletingLastPathComponent
                current = parent.isEmpty ? "/" : parent
            }
            for item in chain where !seen.contains(item) {
                seen.insert(item)
                let path = item == "/" ? (root.isEmpty ? "/" : root) : try fs(item)
                guard let info = lstatInfo(path) else { throw InstallError("\(path) is missing") }
                try require(info.st_mode & S_IFMT != S_IFLNK, "\(path) is a symbolic link; the pkg's files must be real files")
                try require(owners.contains(info.st_uid) && info.st_mode & 0o022 == 0,
                            "\(path) can be changed by a non-root account (owner uid \(info.st_uid), mode \(modeText(info.st_mode))); "
                            + "reinstall the pkg")
                let entries = aclEntries(path)
                try require(entries.isEmpty, "\(path) carries an access control list (\(entries.joined(separator: "; ").prefix(200))), "
                            + "which can grant write access beyond its mode; reinstall the pkg")
            }
        }
    }

    /// The access control entries of one path from `ls -led`; fails closed.
    func aclEntries(_ path: String) -> [String] {
        guard let result = try? tools.run(.ls, ["-led", path]) else { return ["access control list unreadable"] }
        let lines = result.stdout.split(separator: "\n", omittingEmptySubsequences: false)
        let flags = lines.first?.split(separator: " ").first.map(String.init) ?? ""
        let modeField = flags.count >= 10 && flags.count <= 12
            && flags.dropFirst(10).allSatisfy { $0 == "@" || $0 == "+" } && "-bcdlps".contains(flags.first ?? "?")
        guard result.code == 0, modeField else {
            return ["access control list unreadable: ls exit \(result.code)"]
        }
        let entries = lines.dropFirst().filter { line in
            let trimmed = line.drop { $0 == " " || $0 == "\t" }
            guard let colon = trimmed.firstIndex(of: ":"), colon != trimmed.startIndex else { return false }
            return trimmed[..<colon].allSatisfy(PlanRules.isDigit) && trimmed[trimmed.index(after: colon)...].hasPrefix(" ")
        }.map { $0.trimmingCharacters(in: .whitespaces) }
        if flags.dropFirst(10).contains("+") && entries.isEmpty { return ["access control list present (+)"] }
        return entries
    }

    /// An exclusive, non-blocking `flock` on `/Library`, the lock the Python installer
    /// takes (`:1758-1763`), so the CLI, the helper and the installer exclude each other.
    func withInstallerLock<T>(_ body: () throws -> T) throws -> T {
        let path = try fs("/Library")
        let descriptor = open(path, O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else { throw posixError("open \(path)") }
        defer { close(descriptor) }
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            throw InstallError("another installer run holds the lock", refusal: .busy)
        }
        return try body()
    }
}
