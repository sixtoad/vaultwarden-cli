import Foundation

/// The system tools the installer runs, by absolute path, never through PATH
/// (`SYSTEM_TOOLS`, `scripts/macos-provider-install.py:173-182`).
public enum SystemTool: String, CaseIterable {
    case dscl, dseditgroup, dsmemberutil, launchctl, chown, stat, codesign, lipo, ls
    /// P6: `uninstall` forgets the pkg's receipts. The Python installer has no use for it.
    case pkgutil

    public var systemPath: String {
        switch self {
        case .dscl: return "/usr/bin/dscl"
        case .dseditgroup: return "/usr/sbin/dseditgroup"
        case .dsmemberutil: return "/usr/bin/dsmemberutil"
        case .launchctl: return "/bin/launchctl"
        case .chown: return "/usr/sbin/chown"
        case .stat: return "/usr/bin/stat"
        case .codesign: return "/usr/bin/codesign"
        case .lipo: return "/usr/bin/lipo"
        case .ls: return "/bin/ls"
        case .pkgutil: return "/usr/sbin/pkgutil"
        }
    }
}

public struct ToolResult: Equatable {
    public var code: Int32
    public var stdout: String
    public var stderr: String
    public init(code: Int32, stdout: String, stderr: String) {
        self.code = code
        self.stdout = stdout
        self.stderr = stderr
    }
}

/// Runs one tool with a fixed argv and `TOOL_ENV`. No shell is ever involved.
public protocol ToolRunner {
    func run(_ tool: SystemTool, _ arguments: [String]) throws -> ToolResult
}

/// `posix_spawn` (through `Process`) with `TOOL_ENV`, stdin from /dev/null, cwd `/`,
/// and a 120 s bound. `paths` maps a tool to its executable: the system paths in
/// production, a fake tool directory in tests.
public struct ProcessToolRunner: ToolRunner {
    public static let environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C"]
    public static let timeout: TimeInterval = 120
    let paths: [SystemTool: String]

    public static let system = ProcessToolRunner(paths: Dictionary(uniqueKeysWithValues: SystemTool.allCases.map { ($0, $0.systemPath) }))

    public init(paths: [SystemTool: String]) {
        self.paths = paths
    }

    /// Fake tools named like the real ones in `directory`; `ls` stays the system one.
    public static func fakes(in directory: String) -> ProcessToolRunner {
        var paths = Dictionary(uniqueKeysWithValues: SystemTool.allCases.map { ($0, "\(directory)/\($0.rawValue)") })
        paths[.ls] = SystemTool.ls.systemPath
        return ProcessToolRunner(paths: paths)
    }

    public func run(_ tool: SystemTool, _ arguments: [String]) throws -> ToolResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: paths[tool] ?? tool.systemPath)
        process.arguments = arguments
        process.environment = Self.environment
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        let out = Pipe(), err = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            throw InstallError("\(tool.rawValue) could not run: \(error)")
        }
        // Drain both pipes while the child runs so a large output never blocks it.
        let captured = Captured()
        let group = DispatchGroup()
        for (pipe, isOut) in [(out, true), (err, false)] {
            group.enter()
            DispatchQueue.global().async {
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                captured.store(data, isOut: isOut)
                group.leave()
            }
        }
        if group.wait(timeout: .now() + Self.timeout) == .timedOut {
            process.terminate()
            group.wait()
            process.waitUntilExit()
            throw InstallError("\(tool.rawValue) could not run: timed out")
        }
        process.waitUntilExit()
        return ToolResult(code: process.terminationStatus, stdout: String(decoding: captured.stdout, as: UTF8.self),
                          stderr: String(decoding: captured.stderr, as: UTF8.self))
    }
}

private final class Captured: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var stdout = Data()
    private(set) var stderr = Data()

    func store(_ data: Data, isOut: Bool) {
        lock.lock()
        if isOut { stdout = data } else { stderr = data }
        lock.unlock()
    }
}
