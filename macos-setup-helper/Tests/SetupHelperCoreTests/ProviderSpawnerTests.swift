import XCTest
@testable import SetupHelperCore

/// The real spawner, as this test's own account (dropping to another account needs
/// root; the device check covers it): fixed environment, cwd `/`, umask 077,
/// stdin from bytes or a handed-over descriptor, bounded stdout, the exit code.
final class ProviderSpawnerTests: XCTestCase {
    private func invocation(_ script: String, _ input: ProviderInput, uid: UInt32 = getuid(), gid: UInt32 = getgid()) -> ProviderInvocation {
        ProviderInvocation(program: .accessd, executable: "/bin/sh", arguments: ["-c", script], environment: ProcessToolRunner.environment,
                           account: NSUserName(), uid: uid, gid: gid, input: input)
    }

    func testTheChildGetsTheFixedEnvironmentRootCwdAndPrivateUmask() throws {
        let outcome = try ProviderSpawner().run(invocation("pwd; umask; env | sort; exit 3", .none))
        XCTAssertEqual(outcome.code, 3)
        XCTAssertEqual(String(decoding: outcome.stdout, as: UTF8.self),
                       "/\n0077\nLANG=C\nLC_ALL=C\nPATH=/usr/bin:/bin:/usr/sbin:/sbin\nPWD=/\nSHLVL=1\n_=/usr/bin/env\n")
    }

    func testStdinIsTheGivenBytesOrDescriptorAndNothingElseIsInherited() throws {
        let bytes = try ProviderSpawner().run(invocation("cat", .bytes(Data("csr-bytes".utf8))))
        XCTAssertEqual(bytes.stdout, Data("csr-bytes".utf8))
        let pipe = Pipe()
        try pipe.fileHandleForWriting.write(contentsOf: Data("SECRET-CANARY\n".utf8))
        try pipe.fileHandleForWriting.close()
        let handed = try ProviderSpawner().run(invocation("wc -c | tr -d ' '; ls /dev/fd | wc -l | tr -d ' '",
                                                          .descriptor(pipe.fileHandleForReading.fileDescriptor)))
        XCTAssertEqual(String(decoding: handed.stdout, as: UTF8.self).split(separator: "\n"), ["14", "5"],
                       "the child read the 14 bytes; only 0-2 (and ls's own) are open")
        XCTAssertEqual(try pipe.fileHandleForReading.readToEnd() ?? Data(), Data(), "the child consumed it; the helper never read it")
        XCTAssertEqual(try ProviderSpawner().run(invocation("cat >/dev/null; exit 0", .none)).code, 0, "no input is /dev/null")
    }

    func testOutputIsBoundedAndAnotherAccountIsRefusedWithoutRoot() throws {
        XCTAssertEqual(try ProviderSpawner().run(invocation("echo ran", .none, uid: 0)).code, 127, "never as root")
        let large = try ProviderSpawner().run(invocation("head -c 200000 /dev/zero", .none))
        XCTAssertEqual(large.stdout.count, ProviderSpawner.maxStdout)
        XCTAssertEqual(large.code, 0)
        try XCTSkipIf(geteuid() == 0, "as root the child would become the other account")
        let other = try ProviderSpawner().run(invocation("echo ran", .none, uid: getuid() + 1))
        XCTAssertEqual(other.code, 127)
        XCTAssertEqual(other.stdout, Data(), "nothing ran")
    }
}
