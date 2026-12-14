import CryptoKit
import Foundation

/// The port of the Python `Installer` class (design §3.4): every documented
/// destination under a root prefix (`/` in production, a temporary directory in
/// tests), the system tools behind a `ToolRunner`, and the output lines.
/// There is no dry run: `status` is the read-only check.
public final class Installer {
    public let root: String
    let tools: ToolRunner
    let out: (String) -> Void
    /// Polling of `launchctl print` after a bootstrap (`START_WAIT_SECONDS`).
    var startWait: TimeInterval = 10
    var startPoll: TimeInterval = 0.5
    public private(set) var changes = 0

    public init(root: String, tools: ToolRunner, out: @escaping (String) -> Void) {
        let resolved = URL(fileURLWithPath: root).resolvingSymlinksInPath().path
        self.root = resolved == "/" ? "" : resolved
        self.tools = tools
        self.out = out
    }

    // ---- environment ------------------------------------------------------------------
    /// Host path of a documented absolute destination under the root prefix.
    public func fs(_ path: String) throws -> String {
        try require(path.hasPrefix("/") && !path.split(separator: "/").contains(".."), "invalid destination \(path)")
        return root + path
    }

    /// No component below the root prefix may be a symbolic link.
    func checkAncestors(_ path: String) throws {
        var current = root
        for part in path.split(separator: "/") {
            current += "/" + part
            if let info = lstatInfo(current) {
                try require(info.st_mode & S_IFMT != S_IFLNK, "refusing symbolic link at \(current)")
            }
        }
    }

    // ---- actions ----------------------------------------------------------------------
    func act(_ description: String, _ function: () throws -> Void) rethrows {
        changes += 1
        out("+ \(description)")
        try function()
    }

    @discardableResult
    func tool(_ tool: SystemTool, _ arguments: [String], mutating: Bool, check: Bool = true) throws -> ToolResult {
        let shown = ([tool.rawValue] + arguments).joined(separator: " ")
        if mutating {
            changes += 1
            out("+ \(shown)")
        }
        let result = try tools.run(tool, arguments)
        if check && result.code != 0 {
            throw InstallError("\(shown) failed (\(result.code)): \(String(result.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(300)))")
        }
        return result
    }

    // ---- filesystem -------------------------------------------------------------------
    func owner(_ hostPath: String) throws -> (Int, Int) {
        let text = try tool(.stat, ["-f", "%u:%g", hostPath], mutating: false).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = text.split(separator: ":")
        guard parts.count == 2, let uid = Int(parts[0]), let gid = Int(parts[1]) else { throw InstallError("stat printed \(text)") }
        return (uid, gid)
    }

    func chown(_ hostPath: String, _ uid: Int, _ gid: Int) throws {
        try tool(.chown, ["-h", "\(uid):\(gid)", hostPath], mutating: false)
    }

    public enum Kind { case dir, file }

    /// Problems of one entry on disk; [] when it matches, nil when absent.
    func inspect(_ entry: LayoutEntry, _ kind: Kind) throws -> [String]? {
        let path = try fs(entry.path)
        try checkAncestors(entry.path)
        guard let info = lstatInfo(path) else { return nil }
        var problems: [String] = []
        let type = info.st_mode & S_IFMT
        if type == S_IFLNK { return ["\(entry.path) is a symbolic link"] }
        if kind == .dir && type != S_IFDIR { return ["\(entry.path) is not a directory"] }
        if kind == .file {
            if type != S_IFREG { return ["\(entry.path) is not a regular file"] }
            if info.st_nlink != 1 { problems.append("\(entry.path) has \(info.st_nlink) hard links, expected 1") }
        }
        let actual = modeText(info.st_mode)
        if actual != entry.mode { problems.append("\(entry.path) mode \(actual), expected \(entry.mode)") }
        do {
            let found = try owner(path)
            if found != (entry.ownerID, entry.groupID) {
                problems.append("\(entry.path) owner \(found.0):\(found.1), expected \(entry.ownerID):\(entry.groupID)")
            }
        } catch {
            problems.append("\(entry.path) owner unreadable: \(error)")
        }
        return problems
    }

    func ensureDir(_ entry: LayoutEntry) throws {
        guard let problems = try inspect(entry, .dir) else {
            let path = try fs(entry.path)
            try act("mkdir \(entry.path) (\(entry.owner):\(entry.group) \(entry.mode))") {
                try posix(mkdir(path, 0o700), "mkdir \(path)")
                try chown(path, entry.ownerID, entry.groupID)
                try posix(chmod(path, mode_t(entry.mode, radix: 8)!), "chmod \(path)")
            }
            return
        }
        try require(problems.isEmpty, "existing directory differs from the plan; refusing to change it: " + problems.joined(separator: "; "))
    }

    func writeFile(_ destination: String, _ data: Data, uid: Int, gid: Int, mode: mode_t, replace: Bool = false) throws {
        let path = try fs(destination)
        try checkAncestors(destination)
        let parent = (path as NSString).deletingLastPathComponent
        // launchd may read any file in LaunchDaemons: stage the plist under the install root.
        let stagingParent = destination == Layout.daemonPlist ? try fs(Layout.installRoot) : parent
        let temporary = "\(stagingParent)/.\((path as NSString).lastPathComponent).tmp-\(getpid())"
        try act("write \(destination) (\(uid):\(gid) \(modeText(mode)), sha256 \(sha256(data)))") {
            try require(isDirectory(parent), "parent of \(destination) does not exist")
            try require(replace || lstatInfo(path) == nil, "\(destination) appeared during installation")
            do {
                try writeNew(temporary, data)
                try chown(temporary, uid, gid)
                try posix(chmod(temporary, mode), "chmod \(temporary)")
                try posix(rename(temporary, path), "rename \(temporary)")
            } catch {
                if lstatInfo(temporary) != nil { unlink(temporary) }
                throw error
            }
            syncDir(parent)
            if stagingParent != parent { syncDir(stagingParent) }
        }
    }

    func readSmall(_ hostPath: String) throws -> Data { try readBounded(hostPath, Layout.maxSmallBytes) }
    func readPayload(_ hostPath: String) throws -> Data { try readBounded(hostPath, Layout.maxPayloadBytes) }

    func readBounded(_ hostPath: String, _ limit: Int) throws -> Data {
        let descriptor = open(hostPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw posixError("cannot open \(hostPath)") }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        let data = try handle.read(upToCount: limit + 1) ?? Data()
        try require(data.count <= limit, "\(hostPath) is too large")
        return data
    }

    // ---- launchd ----------------------------------------------------------------------
    /// Top-level `key = value` fields of `launchctl print`; nil when not loaded.
    func serviceInfo() throws -> [String: String]? {
        let result = try tool(.launchctl, ["print", Layout.service], mutating: false, check: false)
        guard result.code == 0 else { return nil }
        var info: [String: String] = [:]
        for line in result.stdout.split(separator: "\n", omittingEmptySubsequences: false) where
            line.hasPrefix("\t") && !line.hasPrefix("\t\t") && line.contains(" = ") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard let range = trimmed.range(of: " = ") else { continue }
            let key = String(trimmed[..<range.lowerBound])
            if info[key] == nil { info[key] = String(trimmed[range.upperBound...]) }
        }
        return info
    }

    func loaded() throws -> Bool { try serviceInfo() != nil }

    func disabled() throws -> Bool {
        let text = try tool(.launchctl, ["print-disabled", "system"], mutating: false, check: false).stdout
        for line in text.split(separator: "\n") where line.contains("\"\(Layout.label)\"") {
            return line.contains("=> disabled") || line.contains("=> true")
        }
        return false
    }

    /// `launchctl disable` keeps launchd from loading or restarting the provider.
    func closeAdmission() throws {
        if try !disabled() { try tool(.launchctl, ["disable", Layout.service], mutating: true) }
    }

    func stop() throws {
        if try loaded() {
            // AbandonProcessGroup=true in the plist: consumers survive the provider stop.
            try tool(.launchctl, ["bootout", Layout.service], mutating: true)
            try require(!(try loaded()), "\(Layout.service) is still loaded after bootout")
        } else {
            out("  \(Layout.service) is not loaded")
        }
    }

    func waitRunning() throws -> [String: String] {
        let deadline = Date().addingTimeInterval(startWait)
        var info: [String: String]?
        while true {
            info = try serviceInfo()
            if let info, info["state"] == "running" { return info }
            if Date() >= deadline { break }
            Thread.sleep(forTimeInterval: startPoll)
        }
        guard let info else { throw InstallError("\(Layout.service) did not load") }
        throw InstallError("\(Layout.service) is loaded but not running (state \(info["state"] ?? "unknown"), "
                           + "last exit code \(info["last exit code"] ?? "unknown"))")
    }

    func start() throws {
        try tool(.launchctl, ["enable", Layout.service], mutating: true)
        do {
            try tool(.launchctl, ["bootstrap", "system", try fs(Layout.daemonPlist)], mutating: true)
            let info = try waitRunning()
            out("  \(Layout.service) running, pid \(info["pid"] ?? "unknown")")
        } catch let error as InstallError {
            throw InstallError("\(error.message). The service is not running; inspect with status, and use rollback to "
                               + "return to the previous recorded version if needed")
        }
    }
}

// ---- POSIX helpers ------------------------------------------------------------------------
func lstatInfo(_ path: String) -> stat? {
    var info = stat()
    return lstat(path, &info) == 0 ? info : nil
}

func isDirectory(_ path: String) -> Bool {
    guard let info = lstatInfo(path) else { return false }
    return info.st_mode & S_IFMT == S_IFDIR
}

func isRegularFile(_ path: String) -> Bool {
    guard let info = lstatInfo(path) else { return false }
    return info.st_mode & S_IFMT == S_IFREG
}

func modeText(_ mode: mode_t) -> String { String(format: "%04o", Int(mode & 0o7777)) }

func sha256(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

func posixError(_ what: String) -> InstallError {
    InstallError("\(what): \(String(cString: strerror(errno)))")
}

func posix(_ result: Int32, _ what: String) throws {
    if result != 0 { throw posixError(what) }
}

/// O_CREAT|O_EXCL|O_NOFOLLOW, 0600, written and fsynced.
func writeNew(_ path: String, _ data: Data) throws {
    let descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard descriptor >= 0 else { throw posixError("cannot create \(path)") }
    let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    try handle.write(contentsOf: data)
    try posix(fsync(descriptor), "fsync \(path)")
}

func syncDir(_ path: String) {
    let descriptor = open(path, O_RDONLY | O_CLOEXEC)
    guard descriptor >= 0 else { return }
    fsync(descriptor)
    close(descriptor)
}

func listDirectory(_ path: String) throws -> [String] {
    try FileManager.default.contentsOfDirectory(atPath: path).sorted()
}
