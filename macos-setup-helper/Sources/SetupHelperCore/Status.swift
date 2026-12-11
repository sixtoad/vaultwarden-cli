import Foundation

/// Read-only access to the installed state. The real one reads constant paths under
/// /Library/VaultwardenAccess, never a path from a request.
public protocol SystemProbe {
    /// The receipt's bytes (`installer-receipt.json`), nil when there is none.
    /// Throws when it exists but is not a small regular file.
    func receipt() throws -> Data?
}

/// The `status` verb (§7). P2 reports the helper and the receipt; accounts,
/// memberships, sockets, credential files and launchd state come with the P3 port.
public enum StatusReport {
    public static let receiptPath = "/Library/VaultwardenAccess/installer-receipt.json"

    public static func make(caller: Caller, helperVersion: String, probe: SystemProbe) -> [String: Any] {
        var report: [String: Any] = [
            "helper_version": helperVersion,
            "protocol_version": HelperProtocol.version,
            "implemented_verbs": Verb.implemented.map(\.rawValue).sorted(),
        ]
        let data: Data?
        do {
            data = try probe.receipt()
        } catch {
            report["receipt"] = "unreadable"
            return report
        }
        guard let data else {
            report["receipt"] = "absent"
            report["operator_is_caller"] = false
            return report
        }
        guard let receipt = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let inputs = receipt["inputs"] as? [String: Any] else {
            report["receipt"] = "unreadable"
            return report
        }
        report["receipt"] = "present"
        report["receipt_schema"] = receipt["schema"] as? Int ?? NSNull()
        report["receipt_status"] = receipt["status"] as? String ?? NSNull()
        report["active_version"] = receipt["active_version"] as? String ?? NSNull()
        report["previous_version"] = receipt["previous_version"] as? String ?? NSNull()
        report["operator_is_caller"] = operatorUID(inputs) == caller.uid
        return report
    }

    /// The Python installer stores the plan inputs as written, so the UID may be a
    /// number or a decimal string.
    static func operatorUID(_ inputs: [String: Any]) -> UInt32? {
        if let text = inputs["operator_uid"] as? String,
           text.allSatisfy({ $0.isASCII && $0.isNumber }) { return UInt32(text) }
        if let number = inputs["operator_uid"] as? Int, number >= 0 { return UInt32(exactly: number) }
        return nil
    }
}
