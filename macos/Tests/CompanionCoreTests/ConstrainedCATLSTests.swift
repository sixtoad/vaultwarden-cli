import Foundation
import Security
import XCTest
@testable import CompanionCore

/// Design §8.3 / §15.1: every provider server CA now carries a critical
/// `nameConstraints` (each IP as /32 or /128, each DNS name as a subtree, and a
/// placeholder `DNS:invalid` or `IP:0.0.0.0/32` for an unused form). The
/// companion verifies the provider through `ServerTrust.verifiedLeaf`
/// (SecTrust, the CA as the only anchor), not rustls, so the shape is tested
/// here too: the provider leaf must verify and a leaf the same CA key signs for
/// another name must not. The CA configurations are pinned to the Rust
/// `server_ca_config` output by a Rust test.
final class ConstrainedCATLSTests: XCTestCase {
    private struct Case: Decodable { let variant, ca, leaf, san, host: String; let accepted: Bool }

    func testSecTrustHonoursTheProviderServerCANameConstraint() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("companion-constrained-ca-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let script = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Fixtures/constrained_ca_fixture.py")
        let setup = Process(); setup.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        setup.arguments = ["python3", script.path, directory.path]
        setup.standardOutput = FileHandle.nullDevice
        try setup.run(); setup.waitUntilExit()
        XCTAssertEqual(setup.terminationStatus, 0, "fixture provisioning")
        let cases = try JSONDecoder().decode([Case].self, from: Data(contentsOf: directory.appendingPathComponent("manifest.json")))
        XCTAssertEqual(Set(cases.map(\.variant)), ["loopback", "dns", "companion"])
        XCTAssertTrue(cases.contains { $0.accepted } && cases.contains { !$0.accepted })
        for item in cases {
            let ca = try Data(contentsOf: directory.appendingPathComponent(item.ca))
            let leafData = try Data(contentsOf: directory.appendingPathComponent(item.leaf))
            let leaf = try XCTUnwrap(SecCertificateCreateWithData(nil, leafData as CFData))
            var trust: SecTrust?
            XCTAssertEqual(SecTrustCreateWithCertificates(leaf, SecPolicyCreateBasicX509(), &trust), errSecSuccess)
            let verified = ServerTrust.verifiedLeaf(try XCTUnwrap(trust), host: item.host, trustedCA: ca)
            XCTAssertEqual(verified != nil, item.accepted,
                           "\(item.variant): leaf \(item.san) for host \(item.host) must be \(item.accepted ? "accepted" : "refused")")
            if let verified {
                XCTAssertEqual(SecCertificateCopyData(verified) as Data, leafData)
            }
        }
    }
}
