import XCTest
@testable import SetupHelperCore

/// The P4 request schemas (§7): exact keys, bounded values, decoded before any prompt.
final class CredentialRequestTests: XCTestCase {
    static let backendRequest = #"""
        {"server": "https://vault.example.test", "email": "human@example.test", "client_id": "user.0000",
         "encrypted_key": "2.aXY=|ZGF0YQ==|bWFj", "kdf": "pbkdf2", "kdf_iterations": 600000}
        """#

    private func decode(_ verb: Verb, _ text: String) -> VerbRequest? {
        try? RequestDecoder.decode(verb, Data(text.utf8)).get()
    }

    func testTLSCreateAcceptsLoopbackAndLocalNamesOnly() {
        XCTAssertEqual(decode(.tlsCreate, #"{"server_ips": ["127.0.0.1", "::1"], "server_dns": ["mac.local", "a-b.localhost"], "days": 825, "replace": true}"#),
                       .tlsCreate(TLSCreateRequest(serverIPs: ["127.0.0.1", "::1"], serverDNS: ["mac.local", "a-b.localhost"],
                                                   days: 825, replace: true)))
        for refused in [
            #"{"server_ips": [], "server_dns": [], "days": 1, "replace": false}"#,
            #"{"server_ips": ["10.0.0.1"], "server_dns": [], "days": 1, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1", "127.0.0.1"], "server_dns": [], "days": 1, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": ["example.com"], "days": 1, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": ["Mac.local"], "days": 1, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": [".local"], "days": 1, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": ["a.local", "b.local", "c.local", "d.local", "e.local"], "days": 1, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": [], "days": 0, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": [], "days": 826, "replace": false}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": [], "days": 1, "replace": 0}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": [], "days": 1}"#,
            #"{"server_ips": ["127.0.0.1"], "server_dns": [], "days": 1, "replace": false, "key": "x"}"#,
        ] {
            XCTAssertNil(decode(.tlsCreate, refused), refused)
        }
    }

    func testOnlyAReplacingTLSCreateNeedsDisruptive() {
        let request = TLSCreateRequest(serverIPs: ["127.0.0.1"], serverDNS: [], days: 1, replace: false)
        XCTAssertEqual(VerbRequest.tlsCreate(request).rights(.tlsCreate), [.credentials])
        var replace = request
        replace.replace = true
        XCTAssertEqual(VerbRequest.tlsCreate(replace).rights(.tlsCreate), [.credentials, .disruptive])
        XCTAssertEqual(VerbRequest.empty.rights(.status), [])
        XCTAssertEqual(VerbRequest.companionGrantAdmin(fingerprint: "").rights(.companionGrantAdmin), [.disruptive])
    }

    func testBackendInstallTakesThePBKDF2FieldsAndNoSecret() {
        guard case .backendInstall(let request)? = decode(.backendInstall, Self.backendRequest) else { return XCTFail("refused") }
        XCTAssertEqual(request.kdfIterations, 600_000)
        XCTAssertEqual(request.cliConfig.keys, ["server", "email", "client_id", "encrypted_key", "kdf_iterations"])
        let full = Self.backendRequest.replacingOccurrences(of: "}", with: #", "encrypted_private_key": "2.cA==|cA==|cA==", "org_keys": {"0d1e-aa": "4.x"}}"#)
        guard case .backendInstall(let withOrg)? = decode(.backendInstall, full) else { return XCTFail("refused") }
        XCTAssertEqual(withOrg.orgKeys, ["0d1e-aa": "4.x"])
        let replacements: [(String, String)] = [
            (#""kdf": "pbkdf2""#, #""kdf": "argon2id""#), (#"600000"#, "99999"), ("600000", "2000001"),
            ("https://vault.example.test", "http://vault.example.test"), ("https://vault.example.test", "https://u@vault.example.test"),
            ("https://vault.example.test", "https://vault.example.test/path"), ("2.aXY=|ZGF0YQ==|bWFj", "0.aXY="),
            ("human@example.test", "nobody"), ("user.0000", ""),
            (#""kdf": "pbkdf2""#, #""kdf": "pbkdf2", "client_secret": "s""#), (#""kdf": "pbkdf2", "#, ""),
        ]
        for (from, to) in replacements {
            let text = Self.backendRequest.replacingOccurrences(of: from, with: to)
            XCTAssertNil(decode(.backendInstall, text), "\(from) -> \(to)")
        }
    }

    func testCompanionEnrollTakesCanonicalBase64AndAPrintableLabel() {
        XCTAssertEqual(decode(.companionEnroll, #"{"csr_der": "MAo=", "label": "Sixto's Mac"}"#),
                       .companionEnroll(CompanionEnrollRequest(csrDER: Data([0x30, 0x0a]), label: "Sixto's Mac")))
        let big = Data(repeating: 1, count: 8 * 1024).base64EncodedString()
        XCTAssertNotNil(decode(.companionEnroll, #"{"csr_der": "\#(big)", "label": "M"}"#))
        let tooBig = Data(repeating: 1, count: 8 * 1024 + 1).base64EncodedString()
        for refused in [
            #"{"csr_der": "\#(tooBig)", "label": "M"}"#, #"{"csr_der": "", "label": "M"}"#,
            #"{"csr_der": "MAo", "label": "M"}"#, #"{"csr_der": "MA o=", "label": "M"}"#,
            #"{"csr_der": "MAo=", "label": ""}"#, #"{"csr_der": "MAo=", "label": " Mac"}"#,
            #"{"csr_der": "MAo=", "label": "Mac\n"}"#, #"{"csr_der": "MAo=", "label": "Mäc"}"#,
            #"{"csr_der": "MAo=", "label": "\#(String(repeating: "m", count: 65))"}"#,
            #"{"csr_der": "MAo=", "label": "M", "admin": true}"#,
        ] {
            XCTAssertNil(decode(.companionEnroll, refused), refused)
        }
    }

    func testGrantAdminAndSecretStoreRequests() {
        let fingerprint = String(repeating: "0f", count: 32)
        XCTAssertEqual(decode(.companionGrantAdmin, #"{"fingerprint_sha256": "\#(fingerprint)"}"#),
                       .companionGrantAdmin(fingerprint: fingerprint))
        for refused in [fingerprint.uppercased(), String(fingerprint.dropLast()), fingerprint + "0", "g" + fingerprint.dropFirst()] {
            XCTAssertNil(decode(.companionGrantAdmin, #"{"fingerprint_sha256": "\#(refused)"}"#), refused)
        }
        XCTAssertEqual(decode(.secretStore, #"{"record": "bootstrap-client-secret"}"#), .secretStore)
        for refused in ["{}", #"{"record": "other"}"#, #"{"record": "bootstrap-client-secret", "secret": "s"}"#] {
            XCTAssertNil(decode(.secretStore, refused), refused)
        }
    }
}
