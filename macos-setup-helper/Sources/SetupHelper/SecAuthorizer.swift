import Foundation
import Security
import SetupHelperCore

/// §6.1 step 2: the companion's rightless reference, extended by authd with one
/// right. authd prompts in the security session that created the reference.
struct SecAuthorizer: Authorizer {
    func authorize(_ right: Right, externalForm: Data) -> AuthorizationOutcome {
        guard externalForm.count == MemoryLayout<AuthorizationExternalForm>.size else {
            return .failed(errAuthorizationInvalidRef)
        }
        var form = AuthorizationExternalForm()
        _ = withUnsafeMutableBytes(of: &form) { externalForm.copyBytes(to: $0) }
        var reference: AuthorizationRef?
        var status = AuthorizationCreateFromExternalForm(&form, &reference)
        guard status == errAuthorizationSuccess, let reference else { return .failed(status) }
        defer { AuthorizationFree(reference, []) }
        status = right.rawValue.withCString { name -> OSStatus in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer -> OSStatus in
                var rights = AuthorizationRights(count: 1, items: pointer)
                return AuthorizationCopyRights(reference, &rights, nil, [.interactionAllowed, .extendRights], nil)
            }
        }
        switch status {
        case errAuthorizationSuccess: return .granted
        case errAuthorizationCanceled: return .canceled
        case errAuthorizationDenied, errAuthorizationInteractionNotAllowed: return .denied
        default: return .failed(status)
        }
    }
}
