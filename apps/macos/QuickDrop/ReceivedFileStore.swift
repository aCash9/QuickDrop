import CryptoKit
import Foundation

struct ReceivedFileStore {
    enum SaveError: Error {
        case invalidName
        case sizeMismatch
        case checksumMismatch
    }

    let directory: URL

    /// Reads one chunk at a time until the sender reaches the end of the file.
    func save(
        named name: String,
        expectedSize: Int64,
        expectedDigestBytes: Data,
        beforePublish: (URL) throws -> Void = { _ in },
        validateWrite: (Int64) throws -> Void = { _ in },
        publish: (URL, URL) throws -> Void = { try FileManager.default.linkItem(at: $0, to: $1) },
        nextChunk: () throws -> Data?
    ) throws -> URL {
        try Self.validateName(name)
        guard expectedSize >= 0 else { throw SaveError.sizeMismatch }

        let manager = FileManager.default
        let staging = directory.appendingPathComponent(".quickdrop-\(UUID().uuidString)", isDirectory: true)
        try manager.createDirectory(at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? manager.removeItem(at: staging) }

        let partial = staging.appendingPathComponent("payload.part")
        try Data().write(to: partial, options: .withoutOverwriting)
        let output = try FileHandle(forWritingTo: partial)
        defer { try? output.close() }

        var remaining = expectedSize
        var hash = SHA256()
        while let chunk = try nextChunk() {
            guard chunk.count <= remaining else { throw SaveError.sizeMismatch }
            try validateWrite(remaining)
            try output.write(contentsOf: chunk)
            remaining -= Int64(chunk.count)
            hash.update(data: chunk)
        }
        guard remaining == 0 else { throw SaveError.sizeMismatch }
        guard Data(hash.finalize()) == expectedDigestBytes else { throw SaveError.checksumMismatch }
        try output.synchronize()
        try output.close()

        return try publishVerified(partial, named: name, beforePublish: beforePublish,
                                   validate: { try validateWrite(0) }, publish: publish)
    }

    /// Publishes a private staged file after its caller verifies size and digest.
    func publishVerified(
        _ partial: URL, named name: String,
        beforePublish: (URL) throws -> Void = { _ in },
        validate: () throws -> Void,
        publish: (URL, URL) throws -> Void = { try FileManager.default.linkItem(at: $0, to: $1) }
    ) throws -> URL {
        try Self.validateName(name)
        let manager = FileManager.default
        let filename = name as NSString
        let suffix = filename.pathExtension
        let stem = filename.deletingPathExtension
        var copy = 1
        while true {
            let candidate = copy == 1 ? name : "\(stem) (\(copy))" + (suffix.isEmpty ? "" : ".\(suffix)")
            let destination = directory.appendingPathComponent(candidate)
            do {
                // A hard link publishes the finished file atomically and fails if the name exists.
                if manager.fileExists(atPath: destination.path) { copy += 1; continue }
                try validate()
                try beforePublish(destination)
                try publish(partial, destination)
                return destination
            } catch let error as NSError where
                (error.domain == NSCocoaErrorDomain && error.code == NSFileWriteFileExistsError)
                || (error.domain == NSPOSIXErrorDomain && error.code == Int(EEXIST)) {
                copy += 1
            }
        }
    }

    private static func validateName(_ name: String) throws {
        guard !name.isEmpty, name != ".", name != "..",
              !name.contains("/"), !name.contains("\\"), !name.contains("\0") else {
            throw SaveError.invalidName
        }
    }

}
