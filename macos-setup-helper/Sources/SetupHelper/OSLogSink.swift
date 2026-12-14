import Foundation
import os
import SetupHelperCore

/// §7.4: operation, caller UID, the hash of the caller's cdhash, the result class and
/// the duration. `LogEntry` has no request field, so no request content is logged.
struct OSLogSink: HelperLog {
    private let logger = Logger(subsystem: HelperProtocol.logSubsystem, category: "xpc")

    func record(_ entry: LogEntry) {
        let uid = entry.callerUID.map(String.init) ?? "-"
        logger.notice("""
            \(entry.operation, privacy: .public) uid=\(uid, privacy: .public) \
            cdhash-sha256=\(entry.cdhashDigest ?? "-", privacy: .public) \
            result=\(entry.result, privacy: .public) ms=\(entry.milliseconds, privacy: .public)
            """)
        if let detail = entry.detail {
            logger.notice("\(entry.operation, privacy: .public) refused: \(detail, privacy: .public)")
        }
    }

    func note(_ message: String) {
        logger.notice("\(message, privacy: .public)")
    }
}
