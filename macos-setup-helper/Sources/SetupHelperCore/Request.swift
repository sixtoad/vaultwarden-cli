import Foundation

/// Request decoding (§5.3): a JSON object of at most 16 KiB, then the verb's exact schema.
public enum RequestDecoder {
    public static func object(_ data: Data) -> Result<JSON, Refusal> {
        guard !data.isEmpty, data.count <= HelperProtocol.maxRequestBytes,
              let value = try? JSONReader.parse(data), value.pairs != nil else { return .failure(.invalidRequest) }
        return .success(value)
    }

    /// The exact request of each implemented verb (§7): unknown keys, missing keys and
    /// other types or values are refused. A verb P4 adds brings its schema with it;
    /// until then only the object shape is checked, before the `not_implemented` refusal.
    static let schemas: [Verb: JSON] = [
        .status: .object([]),
        .operatorAdd: .object([]),
        .serviceStart: .object([]),
        // Agent accounts stay manual (design §1, non-goals): only `false` is accepted.
        .providerSetup: .object([("agent_account", .bool(false))]),
        // The UI shows the consequence first; the request must say it did.
        .serviceStop: .object([("acknowledge_active_work", .bool(true))]),
    ]

    public static func validate(_ verb: Verb, _ data: Data) -> Refusal? {
        switch object(data) {
        case .failure(let refusal): return refusal
        case .success(let object):
            guard let schema = schemas[verb] else { return nil }
            return object == schema ? nil : .invalidRequest
        }
    }
}

/// Encodes a reply body. Keys are sorted so tests and logs are stable.
enum ReplyEncoder {
    static func encode(_ object: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    static func encode(_ value: JSON) -> Data { Data(value.encoded(sortKeys: true).utf8) }
}
