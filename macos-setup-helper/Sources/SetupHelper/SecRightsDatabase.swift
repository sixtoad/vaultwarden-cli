import Foundation
import Security
import SetupHelperCore

struct AuthorizationError: Error, CustomStringConvertible {
    let status: OSStatus
    var description: String { "OSStatus \(status)" }
}

/// The authorization database through `AuthorizationRightGet`/`AuthorizationRightSet`.
struct SecRightsDatabase: RightsDatabase {
    func read(_ name: String) throws -> [String: Any]? {
        var definition: CFDictionary?
        let status = AuthorizationRightGet(name, &definition)
        if status == errAuthorizationDenied { return nil }  // no such right
        guard status == errAuthorizationSuccess, let definition else { throw AuthorizationError(status: status) }
        return definition as? [String: Any]
    }

    func write(_ name: String, rule: [String: Any], prompt: String) throws {
        var reference: AuthorizationRef?
        var status = AuthorizationCreate(nil, nil, [], &reference)
        guard status == errAuthorizationSuccess, let reference else { throw AuthorizationError(status: status) }
        defer { AuthorizationFree(reference, []) }
        status = AuthorizationRightSet(reference, name, rule as CFDictionary, prompt as CFString, nil, nil)
        guard status == errAuthorizationSuccess else { throw AuthorizationError(status: status) }
    }
}
