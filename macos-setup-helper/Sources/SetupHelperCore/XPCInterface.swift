import Foundation

/// The XPC interface (§5.3). Versioned by `HelperProtocol.version`, which `hello` returns.
@objc(VWSetupHelper)
public protocol VWSetupHelper {
    /// helperVersion, protocolVersion, minCompanionVersion.
    func hello(reply: @escaping (String, Int, String) -> Void)

    /// `verb` from the closed list, `request` a JSON object of at most 16 KiB,
    /// `authorization` the 32-byte `AuthorizationExternalForm` of a rightless
    /// reference, `secret` the read end of a pipe or nil. The reply is a JSON body
    /// and, on refusal, only the refusal class.
    func call(verb: String, request: Data, authorization: Data, secret: FileHandle?,
              reply: @escaping (Data, String?) -> Void)
}

public enum XPCInterface {
    public static func make() -> NSXPCInterface {
        NSXPCInterface(with: VWSetupHelper.self)
    }
}
