import CProviderSpawn
import Foundation

/// The two provider binaries of the active version (§7: the only non-system code run).
public enum ProviderProgram: String, Sendable {
    case accessd = "vaultwarden-accessd"
    case cli = "vw-access"
}

/// What the child reads on stdin. The helper never reads a descriptor it passes on.
public enum ProviderInput {
    case none
    /// Bytes the helper writes into a fresh pipe (a CSR, `backend.json`'s fields: no secret).
    case bytes(Data)
    /// The companion's secret pipe, or the CLI's own terminal: handed over, never read.
    case descriptor(Int32)
}

/// One run of a provider binary as the provider account: fixed argv, `TOOL_ENV`,
/// cwd `/`, umask 077 (design §7).
public struct ProviderInvocation {
    public let program: ProviderProgram
    /// Host path of the verified binary in `versions/<active>`.
    public let executable: String
    public let arguments: [String]
    public let environment: [String: String]
    public let account: String
    public let uid: UInt32
    public let gid: UInt32
    public let input: ProviderInput
}

public struct ProviderOutcome: Equatable {
    public var code: Int32
    /// At most `ProviderSpawner.maxStdout` bytes: the mode's JSON result.
    public var stdout: Data
    public init(code: Int32, stdout: Data) {
        self.code = code
        self.stdout = stdout
    }
}

public protocol ProviderRunner {
    func run(_ invocation: ProviderInvocation) throws -> ProviderOutcome
}

/// The real runner: `vw_spawn_as` (fork, drop to the account, exec), stdout into a
/// bounded pipe, the helper's own stderr passed through (the LaunchDaemon's is
/// /dev/null; the CLI's is the operator's terminal), and a 120 s bound.
public struct ProviderSpawner: ProviderRunner {
    public static let maxStdout = 64 * 1024
    public static let timeout: TimeInterval = 120

    public init() {}

    public func run(_ invocation: ProviderInvocation) throws -> ProviderOutcome {
        let output = Pipe()
        var stdinFD: Int32
        var feed: Pipe?
        switch invocation.input {
        case .none:
            stdinFD = open("/dev/null", O_RDONLY | O_CLOEXEC)
            guard stdinFD >= 0 else { throw posixError("cannot open /dev/null") }
        case .bytes:
            let pipe = Pipe()
            // A child that exits before reading must not end the helper with SIGPIPE.
            _ = fcntl(pipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
            feed = pipe
            stdinFD = pipe.fileHandleForReading.fileDescriptor
        case .descriptor(let descriptor):
            stdinFD = descriptor
        }
        let pid = try spawn(invocation, stdin: stdinFD, stdout: output.fileHandleForWriting.fileDescriptor)
        if case .none = invocation.input { close(stdinFD) }
        try? output.fileHandleForWriting.close()
        if let feed, case .bytes(let data) = invocation.input {
            try? feed.fileHandleForReading.close()
            DispatchQueue.global().async {
                try? feed.fileHandleForWriting.write(contentsOf: data)
                try? feed.fileHandleForWriting.close()
            }
        }
        let captured = Captured()
        let drained = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            let reader = output.fileHandleForReading
            var data = Data()
            while let chunk = try? reader.read(upToCount: 16 * 1024), !chunk.isEmpty {
                if data.count < Self.maxStdout { data.append(chunk.prefix(Self.maxStdout - data.count)) }
            }
            captured.store(data)
            drained.signal()
        }
        let code = wait(pid)
        _ = drained.wait(timeout: .now() + 5)
        guard let code else { throw InstallError("\(invocation.program.rawValue) did not finish within \(Int(Self.timeout)) s") }
        return ProviderOutcome(code: code, stdout: captured.data)
    }

    private func spawn(_ invocation: ProviderInvocation, stdin: Int32, stdout: Int32) throws -> pid_t {
        let groups = Self.groups(invocation.account, invocation.gid)
        let argv = [invocation.executable] + invocation.arguments
        let envp = invocation.environment.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }
        var pid: pid_t = 0
        let status = withCStrings(argv) { argvPointer in
            withCStrings(envp) { envPointer in
                groups.withUnsafeBufferPointer { buffer in
                    vw_spawn_as(invocation.executable, argvPointer, envPointer, invocation.uid, invocation.gid,
                                buffer.baseAddress, Int32(buffer.count), stdin, stdout, STDERR_FILENO, &pid)
                }
            }
        }
        guard status == 0 else { throw InstallError("\(invocation.program.rawValue) could not start: \(String(cString: strerror(status)))") }
        return pid
    }

    /// The account's groups, as launchd's `InitGroups` gives the provider (at most 16).
    static func groups(_ account: String, _ gid: UInt32) -> [gid_t] {
        var count: Int32 = 64
        var list = [Int32](repeating: 0, count: Int(count))
        guard getgrouplist(account, Int32(bitPattern: gid), &list, &count) == 0 else { return [gid] }
        var groups = [gid]
        for value in list.prefix(Int(count)) {
            let group = gid_t(bitPattern: value)
            if !groups.contains(group) { groups.append(group) }
        }
        return Array(groups.prefix(16))
    }

    /// Exit status, or nil after killing a child that ran past the timeout.
    private func wait(_ pid: pid_t) -> Int32? {
        let deadline = Date().addingTimeInterval(Self.timeout)
        var status: Int32 = 0
        while true {
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid { break }
            if result < 0 && errno != EINTR { return -1 }
            if Date() >= deadline {
                kill(pid, SIGKILL)
                _ = waitpid(pid, &status, 0)
                return nil
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
        let low = status & 0x7f
        return low == 0 ? (status >> 8) & 0xff : 128 + low
    }
}

private func withCStrings<R>(_ strings: [String], _ body: (UnsafePointer<UnsafeMutablePointer<CChar>?>) -> R) -> R {
    var pointers: [UnsafeMutablePointer<CChar>?] = strings.map { strdup($0) }
    pointers.append(nil)
    defer { pointers.forEach { free($0) } }
    return pointers.withUnsafeBufferPointer { body($0.baseAddress!) }
}

private final class Captured: @unchecked Sendable {
    private let lock = NSLock()
    private var stored = Data()
    var data: Data {
        lock.lock()
        defer { lock.unlock() }
        return stored
    }

    func store(_ data: Data) {
        lock.lock()
        stored = data
        lock.unlock()
    }
}
