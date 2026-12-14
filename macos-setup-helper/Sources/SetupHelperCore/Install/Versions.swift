import Foundation

/// The provider binaries of one release, read from a bundle-shaped directory (the
/// pkg's `provider/<V>`, §3.6) and checked like `check_bundle` + `load_bundle`:
/// `bundle.json` names the version and the sha256 of each binary, and the bytes
/// kept are the bytes hashed.
public struct ProviderBundle {
    public let version: String
    public let payloads: [String: Data]
    public var hashes: [String: String] { payloads.mapValues(sha256) }

    public static func load(_ directory: String, version: String) throws -> ProviderBundle {
        let manifestPath = "\(directory)/Contents/Resources/bundle.json"
        guard isRegularFile(manifestPath), let data = try? readFile(manifestPath, Layout.maxSmallBytes),
              let manifest = try? JSONReader.parse(data) else {
            throw InstallError("bundle invalid: cannot read bundle manifest: \(manifestPath)")
        }
        func refuse(_ message: String) -> InstallError { InstallError("bundle invalid: \(message)") }
        guard manifest["platform"] == .string("macos"), manifest["architecture"] == .string("aarch64") else {
            throw refuse("bundle is not a macOS arm64 bundle")
        }
        guard manifest["roles"]?["protected_provider"] == .bool(true) else { throw refuse("bundle does not ship the protected provider") }
        guard manifest["cli_version"] == .string(version) else {
            throw refuse("bundle provider version \(manifest["cli_version"]?.string.map { "'\($0)'" } ?? "None") differs from '\(version)'")
        }
        var entries: [String: JSON] = [:]
        for entry in manifest["payloads"]?.array ?? [] { if let path = entry["path"]?.string { entries[path] = entry } }
        var payloads: [String: Data] = [:]
        for name in Layout.binaries {
            let relative = "\(Layout.bundleHelpers)/\(name)"
            guard let entry = entries[relative], entry["executable"] == .bool(true), let expected = entry["sha256"]?.string else {
                throw refuse("bundle lacks \(relative)")
            }
            let path = "\(directory)/\(relative)"
            let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            guard descriptor >= 0 else { throw InstallError("cannot open bundle payload \(path): \(String(cString: strerror(errno)))") }
            let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            var info = stat()
            guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw refuse("bundle payload missing: \(path)") }
            try require(info.st_nlink == 1, "bundle payload \(path) has \(info.st_nlink) hard links, expected 1")
            let bytes = try handle.read(upToCount: Layout.maxPayloadBytes + 1) ?? Data()
            try require(bytes.count <= Layout.maxPayloadBytes, "bundle payload \(path) is too large")
            // The bytes written are the bytes hashed: no re-read between check and copy.
            guard sha256(bytes) == expected else { throw refuse("bundle payload damaged: \(path)") }
            payloads[name] = bytes
        }
        return ProviderBundle(version: version, payloads: payloads)
    }
}

func readFile(_ path: String, _ limit: Int) throws -> Data {
    let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    guard descriptor >= 0 else { throw posixError("cannot open \(path)") }
    let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    let data = try handle.read(upToCount: limit + 1) ?? Data()
    try require(data.count <= limit, "\(path) is too large")
    return data
}

/// Apple's Developer ID requirement for one team (`designated_requirement`, `:715`).
public func designatedRequirement(_ team: String) -> String {
    "=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and "
        + "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"\(team)\""
}

extension Installer {
    static func versionEntries(_ version: String) -> (String, [(String, String)]) {
        let directory = Layout.versionDir(version)
        return (directory, Layout.binaries.map { ("\(directory)/\($0)", "0555") } + [("\(directory)/\(Layout.plistName)", "0444")])
    }

    /// Architecture and signature of one installed or staged binary.
    func binaryProblems(_ path: String, _ policy: SignaturePolicy) throws -> [String] {
        var problems: [String] = []
        let archs = try tool(.lipo, ["-archs", path], mutating: false, check: false)
        let found = archs.stdout.split(whereSeparator: { $0 == " " || $0 == "\n" || $0 == "\t" }).map(String.init)
        if archs.code != 0 || found != ["arm64"] {
            let shown = found.isEmpty ? String(archs.stderr.trimmingCharacters(in: .whitespacesAndNewlines).prefix(120)) : found.joined(separator: " ")
            problems.append("\(path) is not an arm64-only Mach-O (lipo -archs: \(shown))")
        }
        switch policy {
        case .none:
            return problems + ["\(path): no signature policy recorded"]
        case .team(let team):
            if try tool(.codesign, ["--verify", "--strict", "-R", designatedRequirement(team), path], mutating: false, check: false).code != 0 {
                problems.append("\(path) fails codesign --verify --strict for team \(team)")
            }
        case .development:
            if try tool(.codesign, ["--verify", "--strict", path], mutating: false, check: false).code != 0 {
                problems.append("\(path) fails codesign --verify --strict")
            } else {
                let info = try tool(.codesign, ["-d", "--verbose=2", path], mutating: false, check: false)
                let teams = (info.stdout + "\n" + info.stderr).split(separator: "\n")
                    .filter { $0.hasPrefix("TeamIdentifier=") }.map { $0.dropFirst("TeamIdentifier=".count).trimmingCharacters(in: .whitespaces) }
                if info.code != 0 {
                    problems.append("\(path): codesign -d failed")
                } else if let team = teams.first(where: { $0 != "not set" }) {
                    problems.append("\(path) is signed by team \(teams[0]); pass --team-id \(team) (development signatures are only accepted for ad-hoc builds)")
                }
            }
        }
        return problems
    }

    /// Problems of an installed version against its receipt record; [] when intact.
    func verifyVersion(_ version: String, _ record: Receipt.VersionRecord) throws -> [String] {
        let (directory, entries) = Self.versionEntries(version)
        guard var problems = try inspect(.expect(directory, uid: 0, gid: 0, mode: "0555"), .dir) else { return ["\(directory) is missing"] }
        if !problems.isEmpty { return problems }
        let names = try listDirectory(try fs(directory))
        let expectedNames = entries.map { ($0.0 as NSString).lastPathComponent }.sorted()
        if names != expectedNames { return ["\(directory) contains \(pyList(names)), expected \(pyList(expectedNames))"] }
        var expected = record.binaries
        expected[Layout.plistName] = record.plistSHA256
        for (path, mode) in entries {
            guard let found = try inspect(.expect(path, uid: 0, gid: 0, mode: mode), .file) else {
                problems.append("\(path) is missing")
                continue
            }
            problems += found
            if found.isEmpty {
                let name = (path as NSString).lastPathComponent
                let digest = sha256(try readPayload(try fs(path)))
                if digest != expected[name] { problems.append("\(path) sha256 \(digest) differs from the recorded \(expected[name] ?? "")") }
            }
        }
        if problems.isEmpty {
            for name in Layout.binaries {
                problems += try binaryProblems(try fs("\(directory)/\(name)"), SignaturePolicy(json: record.signature) ?? .none)
            }
        }
        return problems
    }

    func storedPlist(_ version: String) throws -> Data { try readSmall(try fs("\(Layout.versionDir(version))/\(Layout.plistName)")) }

    /// Stage a complete verified version and rename it into place. Never overwrites.
    @discardableResult
    func installVersion(_ bundle: ProviderBundle, plist: Data, policy: SignaturePolicy) throws -> Bool {
        let version = bundle.version
        let (directory, _) = Self.versionEntries(version)
        let target = try fs(directory)
        try checkAncestors(directory)
        let record = Receipt.VersionRecord(binaries: bundle.hashes, plistSHA256: sha256(plist), signature: policy.json)
        if lstatInfo(target) != nil {
            let problems = try verifyVersion(version, record)
            try require(problems.isEmpty, "version \(version) already exists and differs; it is never overwritten: " + problems.joined(separator: "; "))
            out("  version \(version) already installed and verified")
            return false
        }
        let staging = try fs("\(Layout.installRoot)/versions/.staging-\(version)")
        if lstatInfo(staging) != nil {
            let allowed = Set(Layout.binaries + [Layout.plistName])
            try require(isDirectory(staging) && Set(try listDirectory(staging)).isSubset(of: allowed),
                        "unexpected leftover \(staging); inspect and remove it manually")
            try act("remove leftover staging directory \((staging as NSString).lastPathComponent)") { try removeTree(staging) }
        }
        for name in Layout.binaries { out("  \(name): sha256 \(record.binaries[name]!) (bundle \(Layout.bundleHelpers)/\(name))") }
        try act("install version \(version) into \(directory) (root:wheel 0555, binaries 0555, plist 0444) via staging and rename") {
            try posix(mkdir(staging, 0o700), "mkdir \(staging)")
            var contents = bundle.payloads
            contents[Layout.plistName] = plist
            for name in contents.keys.sorted() {
                let path = "\(staging)/\(name)"
                try writeNew(path, contents[name]!)
                try chown(path, 0, 0)
                try posix(chmod(path, name == Layout.plistName ? 0o444 : 0o555), "chmod \(path)")
            }
            for name in Layout.binaries {
                let problems = try binaryProblems("\(staging)/\(name)", policy)
                try require(problems.isEmpty, "staged binary failed verification: " + problems.joined(separator: "; "))
            }
            try chown(staging, 0, 0)
            try posix(chmod(staging, 0o555), "chmod \(staging)")
            syncDir(staging)
            try require(lstatInfo(target) == nil, "\(directory) appeared during staging")
            try posix(rename(staging, target), "rename \(staging)")
            syncDir((target as NSString).deletingLastPathComponent)
        }
        let problems = try verifyVersion(version, record)
        try require(problems.isEmpty, "installed version failed verification: " + problems.joined(separator: "; "))
        return true
    }
}

/// Python's `repr` of a list of strings, for messages copied from the installer.
func pyList(_ items: [String]) -> String { "[" + items.map { "'\($0)'" }.joined(separator: ", ") + "]" }

/// Removes a directory tree without following any symbolic link: every directory is
/// opened O_NOFOLLOW and handled through its descriptor (`remove_tree`).
func removeTree(_ path: String) throws {
    let parentPath = (path as NSString).deletingLastPathComponent
    let name = (path as NSString).lastPathComponent
    let parent = open(parentPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard parent >= 0 else { throw posixError("open \(parentPath)") }
    defer { close(parent) }
    var info = stat()
    try posix(fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW), "stat \(path)")
    try require(info.st_mode & S_IFMT == S_IFDIR, "refusing to remove \(path): not a real directory")
    try removeDirectory(parent, name, info)
}

private func removeDirectory(_ parent: Int32, _ name: String, _ info: stat) throws {
    let descriptor = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard descriptor >= 0 else { throw posixError("open \(name)") }
    do {
        var opened = stat()
        try posix(fstat(descriptor, &opened), "stat \(name)")
        try require(opened.st_dev == info.st_dev && opened.st_ino == info.st_ino, "\(name) changed during removal")
        try posix(fchmod(descriptor, 0o700), "chmod \(name)")
        for child in try entries(descriptor) {
            var childInfo = stat()
            try posix(fstatat(descriptor, child, &childInfo, AT_SYMLINK_NOFOLLOW), "stat \(child)")
            if childInfo.st_mode & S_IFMT == S_IFDIR {
                try removeDirectory(descriptor, child, childInfo)
            } else {
                try posix(unlinkat(descriptor, child, 0), "unlink \(child)")
            }
        }
    } catch {
        close(descriptor)
        throw error
    }
    close(descriptor)
    try posix(unlinkat(parent, name, AT_REMOVEDIR), "rmdir \(name)")
}

/// The names in an open directory, read through a duplicate of its descriptor.
private func entries(_ descriptor: Int32) throws -> [String] {
    let copy = dup(descriptor)
    guard copy >= 0, let stream = fdopendir(copy) else { throw posixError("readdir") }
    defer { closedir(stream) }
    var names: [String] = []
    while let entry = readdir(stream) {
        let name = withUnsafeBytes(of: entry.pointee.d_name) { raw in
            String(decoding: raw.prefix(Int(entry.pointee.d_namlen)), as: UTF8.self)
        }
        if name != "." && name != ".." { names.append(name) }
    }
    return names
}
