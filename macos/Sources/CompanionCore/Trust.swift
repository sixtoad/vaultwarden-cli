import CryptoKit
import Foundation
import Security

public struct ProviderConfiguration: Codable, Sendable {
    public let endpoint: URL
    public let trustedCA: Data
    public let leafSHA256: String
    public let identityReference: Data
    public init(endpoint: URL, trustedCA: Data, leafSHA256: String, identityReference: Data) throws {
        guard endpoint.scheme == "https", let host = endpoint.host, !host.isEmpty,
              endpoint.user == nil, endpoint.password == nil, endpoint.query == nil, endpoint.fragment == nil,
              ["", "/", "/v1/companion"].contains(endpoint.path),
              validHex(leafSHA256, count: 64), !identityReference.isEmpty,
              SecCertificateCreateWithData(nil, trustedCA as CFData) != nil else { throw CompanionError.configuration }
        var parts = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)!
        parts.path = "/v1/companion"
        self.endpoint = parts.url!; self.trustedCA = trustedCA
        self.leafSHA256 = leafSHA256; self.identityReference = identityReference
    }
    public func validated() throws -> Self {
        try Self(endpoint: endpoint, trustedCA: trustedCA, leafSHA256: leafSHA256, identityReference: identityReference)
    }
}

public enum KeychainIdentity {
    /// PKCS#12 is imported into the operator's Keychain; only its opaque persistent reference is saved in preferences.
    #if os(macOS)
    public static func importPKCS12(_ data: Data, passphrase: String, keychain: SecKeychain? = nil) throws -> Data {
        var options: [String: Any] = [kSecImportExportPassphrase as String: passphrase]
        if let keychain { options[kSecImportExportKeychain as String] = keychain }
        return try importPKCS12(data, options: options)
    }
    #else
    /// iOS: `SecPKCS12Import` only decodes. The identity is added explicitly,
    /// readable only while this device is unlocked and never migrated to
    /// another device or backup (`...ThisDeviceOnly`). The key stays in the
    /// app's Keychain; Dart and Rust only ever see the persistent reference.
    public static func importPKCS12(_ data: Data, passphrase: String) throws -> Data {
        try importPKCS12(data, options: [kSecImportExportPassphrase as String: passphrase])
    }
    #endif
    private static func importPKCS12(_ data: Data, options: [String: Any]) throws -> Data {
        var items: CFArray?
        guard SecPKCS12Import(data as CFData, options as CFDictionary, &items) == errSecSuccess,
              let first = (items as? [[String: Any]])?.first,
              let identityValue = first[kSecImportItemIdentity as String] else { throw CompanionError.configuration }
        let identity = identityValue as! SecIdentity
        var reference: CFTypeRef?
        #if os(macOS)
        let query: [String: Any] = [kSecClass as String: kSecClassIdentity,
                                   kSecMatchItemList as String: [identity],
                                   kSecReturnPersistentRef as String: true]
        guard SecItemCopyMatching(query as CFDictionary, &reference) == errSecSuccess,
              let reference = reference as? Data else { throw CompanionError.configuration }
        #else
        let add: [String: Any] = [kSecValueRef as String: identity,
                                  kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                  kSecReturnPersistentRef as String: true]
        var status = SecItemAdd(add as CFDictionary, &reference)
        if status == errSecDuplicateItem {
            // Keychain items outlive an app reinstall. Re-importing the same
            // package finds that identity. Anything else on this key (a renewed
            // certificate, a stale identity from an earlier install) is the
            // replaced identity: delete it and add the imported one once. The
            // certificate check below still refuses anything not byte-identical.
            status = SecItemCopyMatching(IOSIdentityQueries.lookup(identity) as CFDictionary, &reference)
            if status != errSecSuccess || !persistedCertificateMatches(reference, identity) {
                var key: SecKey?
                guard SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key,
                      let publicKey = SecKeyCopyPublicKey(key),
                      let hash = IOSIdentityQueries.publicKeyHash(publicKey) else { throw CompanionError.configuration }
                for query in IOSIdentityQueries.replaced(publicKeyHash: hash) {
                    let deleted = SecItemDelete(query as CFDictionary)
                    guard deleted == errSecSuccess || deleted == errSecItemNotFound else { throw CompanionError.configuration }
                }
                reference = nil
                status = SecItemAdd(add as CFDictionary, &reference)
            }
        }
        guard status == errSecSuccess, let reference = reference as? Data else { throw CompanionError.configuration }
        #endif
        // Keychain certificate uniqueness can reject a renewed certificate that
        // collides with an older issuer/serial. Never return that older identity.
        var importedCertificate: SecCertificate?
        var persistedCertificate: SecCertificate?
        let persistedIdentity = try resolve(reference)
        guard SecIdentityCopyCertificate(identity, &importedCertificate) == errSecSuccess,
              SecIdentityCopyCertificate(persistedIdentity, &persistedCertificate) == errSecSuccess,
              let importedCertificate, let persistedCertificate,
              SecCertificateCopyData(importedCertificate) as Data == SecCertificateCopyData(persistedCertificate) as Data
        else { throw CompanionError.configuration }
        return reference
    }
    public static func resolve(_ reference: Data) throws -> SecIdentity {
        var result: CFTypeRef?
        guard SecItemCopyMatching([kSecValuePersistentRef as String: reference,
                                   kSecReturnRef as String: true,
                                   kSecClass as String: kSecClassIdentity] as CFDictionary, &result) == errSecSuccess,
              let result, CFGetTypeID(result) == SecIdentityGetTypeID() else { throw CompanionError.configuration }
        return (result as! SecIdentity)
    }
    #if os(iOS)
    private static func persistedCertificateMatches(_ reference: CFTypeRef?, _ identity: SecIdentity) -> Bool {
        var imported: SecCertificate?
        var persisted: SecCertificate?
        guard let reference = reference as? Data, let persistedIdentity = try? resolve(reference),
              SecIdentityCopyCertificate(identity, &imported) == errSecSuccess,
              SecIdentityCopyCertificate(persistedIdentity, &persisted) == errSecSuccess,
              let imported, let persisted else { return false }
        return SecCertificateCopyData(imported) as Data == SecCertificateCopyData(persisted) as Data
    }
    #endif
    public static func fingerprint(_ reference: Data) throws -> String {
        let identity = try resolve(reference)
        var certificate: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate else { throw CompanionError.configuration }
        return fingerprintDER(SecCertificateCopyData(certificate) as Data)
    }
    static func fingerprintDER(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
}

/// Keychain queries of the iOS identity import (#60). Pure, so the macOS host
/// tests them; only the iOS branch of `KeychainIdentity` calls them, and the
/// macOS import never does.
enum IOSIdentityQueries {
    /// The persisted identity that matches the imported one.
    static func lookup(_ identity: CFTypeRef) -> [String: Any] {
        [kSecClass as String: kSecClassIdentity,
         kSecValueRef as String: identity,
         kSecReturnPersistentRef as String: true]
    }
    /// The Keychain's key identity: SHA-1 of the public key's external
    /// representation, stored as a key's `kSecAttrApplicationLabel` and a
    /// certificate's `kSecAttrPublicKeyHash`.
    static func publicKeyHash(_ publicKey: SecKey) -> Data? {
        guard let bytes = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else { return nil }
        return Data(Insecure.SHA1.hash(data: bytes))
    }
    /// Everything an identity on this key left behind: the old certificate
    /// (a renewal on the same key) and the private key itself.
    static func replaced(publicKeyHash: Data) -> [[String: Any]] {
        [[kSecClass as String: kSecClassCertificate, kSecAttrPublicKeyHash as String: publicKeyHash],
         [kSecClass as String: kSecClassKey, kSecAttrApplicationLabel as String: publicKeyHash]]
    }
}

/// The provider's server-trust evaluation: an SSL policy for `host`, the
/// configured CA as the only anchor, no network fetch. Returns the evaluated
/// chain's leaf (whose pin the caller then checks), or nil when SecTrust
/// refuses the chain, e.g. a leaf outside the CA's name constraint.
enum ServerTrust {
    static func verifiedLeaf(_ trust: SecTrust, host: String, trustedCA: Data) -> SecCertificate? {
        guard let ca = SecCertificateCreateWithData(nil, trustedCA as CFData),
              SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString)) == errSecSuccess,
              SecTrustSetAnchorCertificates(trust, [ca] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil),
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first
        else { return nil }
        return leaf
    }
}

public actor PinnedTransport: CompanionTransport {
    private let configuration: ProviderConfiguration
    private var activeRequests = 0
    public init(configuration: ProviderConfiguration) throws { self.configuration = try configuration.validated() }
    public func send(_ body: Data) async throws -> Data {
        guard body.count <= 16_384, activeRequests < 8 else { throw CompanionError.oversized }
        activeRequests += 1
        defer { activeRequests -= 1 }
        let identity = try KeychainIdentity.resolve(configuration.identityReference)
        let timeout = RequestTimeoutPolicy.interval(for: body)
        let delegate = RequestDelegate(configuration: configuration, identity: identity)
        let sessionConfiguration = URLSessionConfiguration.ephemeral
        sessionConfiguration.urlCache = nil
        sessionConfiguration.httpCookieStorage = nil
        sessionConfiguration.urlCredentialStorage = nil
        sessionConfiguration.httpShouldSetCookies = false
        sessionConfiguration.httpShouldUsePipelining = false
        sessionConfiguration.httpMaximumConnectionsPerHost = 1
        sessionConfiguration.timeoutIntervalForRequest = timeout
        sessionConfiguration.timeoutIntervalForResource = timeout
        sessionConfiguration.waitsForConnectivity = false
        sessionConfiguration.tlsMinimumSupportedProtocolVersion = .TLSv12
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        let session = URLSession(configuration: sessionConfiguration, delegate: delegate, delegateQueue: queue)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: configuration.endpoint, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        request.setValue("close", forHTTPHeaderField: "Connection")
        request.setValue(String(body.count), forHTTPHeaderField: "Content-Length")
        return try await withCheckedThrowingContinuation { continuation in
            delegate.continuation = continuation
            session.dataTask(with: request).resume()
        }
    }
}

private final class RequestDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    let configuration: ProviderConfiguration
    let identity: SecIdentity
    var continuation: CheckedContinuation<Data, Error>?
    private var bytes = Data()
    private var failure: CompanionError?
    private var httpStatus: Int?
    init(configuration: ProviderConfiguration, identity: SecIdentity) {
        self.configuration = configuration; self.identity = identity
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        authenticate(challenge, completionHandler: completionHandler)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        authenticate(challenge, completionHandler: completionHandler)
    }
    private func authenticate(_ challenge: URLAuthenticationChallenge,
                              completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.previousFailureCount == 0,
              challenge.protectionSpace.host == configuration.endpoint.host else {
            completionHandler(.cancelAuthenticationChallenge, nil); return
        }
        switch challenge.protectionSpace.authenticationMethod {
        case NSURLAuthenticationMethodServerTrust:
            guard let trust = challenge.protectionSpace.serverTrust,
                  let leaf = ServerTrust.verifiedLeaf(trust, host: configuration.endpoint.host!, trustedCA: configuration.trustedCA),
                  KeychainIdentity.fingerprintDER(SecCertificateCopyData(leaf) as Data) == configuration.leafSHA256 else {
                completionHandler(.cancelAuthenticationChallenge, nil); return
            }
            completionHandler(.useCredential, URLCredential(trust: trust))
        case NSURLAuthenticationMethodClientCertificate:
            completionHandler(.useCredential, URLCredential(identity: identity, certificates: nil, persistence: .none))
        default: completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        failure = .invalidResponse
        completionHandler(nil)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    needNewBodyStream completionHandler: @escaping (InputStream?) -> Void) {
        // A request body is single-use. Never supply one for an automatic replay.
        completionHandler(nil)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let response = response as? HTTPURLResponse,
              response.url == configuration.endpoint,
              [200, 400, 403, 409, 422, 429, 503].contains(response.statusCode),
              response.mimeType == "application/json",
              response.value(forHTTPHeaderField: "Content-Encoding") == nil,
              response.expectedContentLength >= 0,
              response.expectedContentLength <= 1_048_576 else {
            failure = .invalidResponse; completionHandler(.cancel); return
        }
        httpStatus = response.statusCode
        completionHandler(.allow)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard bytes.count <= 1_048_576 - data.count else { failure = .oversized; dataTask.cancel(); return }
        bytes.append(data)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let callback = continuation
        continuation = nil
        if let failure { callback?.resume(throwing: failure) }
        else if let error { callback?.resume(throwing: RequestTimeoutPolicy.classify(error)) }
        else {
            do {
                // HTTP and JSON form one protocol response. Never treat an error
                // under 200 as a definite rejection, or a success under 503 as success.
                guard let httpStatus,
                      let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
                    throw CompanionError.invalidResponse
                }
                if httpStatus == 200 {
                    guard object["error"] == nil else { throw CompanionError.invalidResponse }
                } else {
                    let envelope = try JSONDecoder().decode(ErrorResponse.self, from: bytes)
                    guard ErrorResponse.httpStatus[envelope.error] == httpStatus else { throw CompanionError.invalidResponse }
                }
                callback?.resume(returning: bytes)
            } catch { callback?.resume(throwing: CompanionError.invalidResponse) }
        }
        bytes.removeAll(keepingCapacity: false)
    }
}
