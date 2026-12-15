import Foundation

/// The result of asking authd for one right (§6.1).
public enum AuthorizationOutcome: Equatable, Sendable {
    case granted
    /// `errAuthorizationCanceled`: the user pressed Cancel.
    case canceled
    /// `errAuthorizationDenied`/`errAuthorizationInteractionNotAllowed`: wrong
    /// password, not an administrator, or no session to prompt in.
    case denied
    /// The external form did not resolve, or another Authorization error.
    case failed(Int32)
}

/// Turns the companion's 32-byte external form into a decision for one right.
/// The real one calls `AuthorizationCreateFromExternalForm`, then
/// `AuthorizationCopyRights(.interactionAllowed, .extendRights)`, which prompts.
public protocol Authorizer {
    func authorize(_ right: Right, externalForm: Data) -> AuthorizationOutcome
}

public enum AuthorizationPolicy {
    /// nil when the verb may proceed; otherwise the refusal to reply with.
    /// A verb without a right never reaches the authorizer, so `status` never prompts.
    public static func check(_ verb: Verb, externalForm: Data, rightsIntact: Bool,
                             authorizer: Authorizer) -> Refusal? {
        check(verb.right.map { [$0] } ?? [], externalForm: externalForm, rightsIntact: rightsIntact, authorizer: authorizer)
    }

    /// Each right in order, one authd call each (a `tls.create` that replaces asks
    /// `credentials`, then `disruptive`, which always prompts); the first refusal stops.
    public static func check(_ rights: [Right], externalForm: Data, rightsIntact: Bool,
                             authorizer: Authorizer) -> Refusal? {
        guard !rights.isEmpty else { return nil }
        guard rightsIntact else { return .rightsTampered }
        guard externalForm.count == HelperProtocol.externalFormBytes else { return .invalidRequest }
        for right in rights {
            switch authorizer.authorize(right, externalForm: externalForm) {
            case .granted: continue
            case .canceled: return .canceled
            case .denied: return .denied
            case .failed: return .internal
            }
        }
        return nil
    }
}
