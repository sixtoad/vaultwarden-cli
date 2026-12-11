import Foundation

/// Request decoding (§5.3): a JSON object of at most 16 KiB, then the verb's exact schema.
public enum RequestDecoder {
    public static func object(_ data: Data) -> Result<[String: Any], Refusal> {
        guard !data.isEmpty, data.count <= HelperProtocol.maxRequestBytes,
              let value = try? JSONSerialization.jsonObject(with: data, options: []),
              let object = value as? [String: Any] else { return .failure(.invalidRequest) }
        return .success(object)
    }

    /// The exact schema of each implemented verb. A verb P3/P4 adds brings its
    /// schema with it; until then only the object shape is checked, before the refusal.
    public static func validate(_ verb: Verb, _ data: Data) -> Refusal? {
        switch object(data) {
        case .failure(let refusal): return refusal
        case .success(let object):
            switch verb {
            case .status: return object.isEmpty ? nil : .invalidRequest
            default: return nil
            }
        }
    }
}

/// Encodes a reply body. Keys are sorted so tests and logs are stable.
enum ReplyEncoder {
    static func encode(_ object: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
    }
}
