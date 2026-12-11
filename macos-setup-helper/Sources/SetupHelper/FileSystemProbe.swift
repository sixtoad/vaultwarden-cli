import Foundation
import SetupHelperCore

/// Reads the receipt at its constant path: a regular file owned by root, not a
/// symbolic link, at most 1 MiB.
struct FileSystemProbe: SystemProbe {
    static let maxReceiptBytes = 1024 * 1024

    func receipt() throws -> Data? {
        let descriptor = open(StatusReport.receiptPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if descriptor < 0 {
            if errno == ENOENT { return nil }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0,
              info.st_mode & 0o022 == 0, info.st_size <= Self.maxReceiptBytes else {
            throw POSIXError(.EPERM)
        }
        return try handle.read(upToCount: Self.maxReceiptBytes + 1) ?? Data()
    }
}
