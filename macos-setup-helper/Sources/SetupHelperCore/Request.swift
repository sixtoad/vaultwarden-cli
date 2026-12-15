import Foundation

/// Request decoding (§5.3): a JSON object of at most 16 KiB, then the verb's exact schema.
public enum RequestDecoder {
    public static func object(_ data: Data) -> Result<JSON, Refusal> {
        guard !data.isEmpty, data.count <= HelperProtocol.maxRequestBytes,
              let value = try? JSONReader.parse(data), value.pairs != nil else { return .failure(.invalidRequest) }
        return .success(value)
    }

    /// The exact request of the P3 verbs (§7): unknown keys, missing keys and other
    /// types or values are refused. The P4 verbs decode into typed values.
    static let schemas: [Verb: JSON] = [
        .status: .object([]),
        .operatorAdd: .object([]),
        .serviceStart: .object([]),
        // Agent accounts stay manual (design §1, non-goals): only `false` is accepted.
        .providerSetup: .object([("agent_account", .bool(false))]),
        // The UI shows the consequence first; the request must say it did.
        .serviceStop: .object([("acknowledge_active_work", .bool(true))]),
    ]

    public static func decode(_ verb: Verb, _ data: Data) -> Result<VerbRequest, Refusal> {
        switch object(data) {
        case .failure(let refusal): return .failure(refusal)
        case .success(let object): return decode(verb, object).map(Result.success) ?? .failure(.invalidRequest)
        }
    }

    static func decode(_ verb: Verb, _ object: JSON) -> VerbRequest? {
        if let schema = schemas[verb] {
            guard object == schema else { return nil }
            switch verb {
            case .providerSetup: return .providerSetup
            case .serviceStop: return .serviceStop
            default: return .empty
            }
        }
        switch verb {
        case .tlsCreate: return CredentialRequestDecoder.tlsCreate(object).map(VerbRequest.tlsCreate)
        case .backendInstall: return CredentialRequestDecoder.backendInstall(object).map(VerbRequest.backendInstall)
        case .secretStore: return CredentialRequestDecoder.secretStore(object) ? .secretStore : nil
        case .companionEnroll: return CredentialRequestDecoder.companionEnroll(object).map(VerbRequest.companionEnroll)
        case .companionGrantAdmin:
            return CredentialRequestDecoder.grantAdmin(object).map { VerbRequest.companionGrantAdmin(fingerprint: $0) }
        default: return nil
        }
    }

    public static func validate(_ verb: Verb, _ data: Data) -> Refusal? {
        if case .failure(let refusal) = decode(verb, data) { return refusal }
        return nil
    }
}

/// Encodes a reply body. Keys are sorted so tests and logs are stable.
enum ReplyEncoder {
    static func encode(_ object: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    static func encode(_ value: JSON) -> Data { Data(value.encoded(sortKeys: true).utf8) }
}
