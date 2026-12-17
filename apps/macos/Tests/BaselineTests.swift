import CryptoKit
import Foundation

@main
struct BaselineTests {
    enum Interrupted: Error { case disconnected }
    static var checks = 0

    static func check(_ condition: @autoclosure () throws -> Bool, _ message: String) throws {
        guard try condition() else { fatalError(message) }
        checks += 1
    }

    static func main() throws {
        try check(pairingCode(String(repeating: "0123456789abcdef", count: 4),
                              String(repeating: "0123456789abcdef", count: 2)) == "4153 AE9F 7E46",
                  "v1 pairing code fixed vector")
        try check(pairingCode("", "") == "E3B0 C442 98FC", "digest formatting")
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = ReceivedFileStore(directory: directory)
        let payload = Data([0, 1, 127, 255, 10])
        let digest = Data(SHA256.hash(data: payload))
        func save(_ name: String) throws -> URL {
            var chunks = [Data(payload.prefix(2)), Data(payload.dropFirst(2))]
            return try store.save(named: name, expectedSize: Int64(payload.count), expectedDigestBytes: digest) {
                chunks.isEmpty ? nil : chunks.removeFirst()
            }
        }
        let first = try save("photo.bin")
        try check(Data(contentsOf: first) == payload, "original bytes preserved")
        let second = try save("photo.bin")
        let third = try save("photo.bin")
        try check(second.lastPathComponent == "photo (2).bin", "duplicate extension preserved")
        try check(third.lastPathComponent == "photo (3).bin", "repeated duplicates")
        try check(Data(contentsOf: first) == payload, "duplicate never overwrites original")
        _ = try save("plain")
        try check(save("plain").lastPathComponent == "plain (2)", "extensionless duplicate")
        let empty = try store.save(named: "empty", expectedSize: 0,
                                   expectedDigestBytes: Data(SHA256.hash(data: Data()))) { nil }
        try check(Data(contentsOf: empty).isEmpty, "empty file")
        let published = try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
        func unchanged() throws {
            try check(FileManager.default.contentsOfDirectory(atPath: directory.path).sorted() == published,
                      "failed save leaves no partial and preserves published files")
        }
        for name in ["", ".", "..", "../escape", "a/b", "a\\b", "a\0b"] {
            do { _ = try save(name); fatalError("unsafe name accepted") }
            catch ReceivedFileStore.SaveError.invalidName { checks += 1 }
            try unchanged()
        }
        for size: Int64 in [-1, 4, 6] {
            var sent = false
            do {
                _ = try store.save(named: "bad-size", expectedSize: size, expectedDigestBytes: digest) {
                    defer { sent = true }; return sent ? nil : payload
                }
                fatalError("invalid length accepted")
            } catch ReceivedFileStore.SaveError.sizeMismatch { checks += 1 }
            try unchanged()
        }
        var sent = false
        do {
            _ = try store.save(named: "bad-hash", expectedSize: 5, expectedDigestBytes: Data(repeating: 0, count: 32)) {
                defer { sent = true }; return sent ? nil : payload
            }
            fatalError("checksum mismatch accepted")
        } catch ReceivedFileStore.SaveError.checksumMismatch { checks += 1 }
        try unchanged()
        sent = false
        do {
            _ = try store.save(named: "interrupted", expectedSize: 5, expectedDigestBytes: digest) {
                // Staging is private and the final name is absent while writing.
                try check(!FileManager.default.fileExists(atPath: directory.appendingPathComponent("interrupted").path),
                          "not published before verification")
                let staging = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
                    .first { $0.lastPathComponent.hasPrefix(".quickdrop-") }!
                let attrs = try FileManager.default.attributesOfItem(atPath: staging.path)
                try check((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o700, "private staging permissions")
                if sent { throw Interrupted.disconnected }
                sent = true
                return Data(payload.prefix(2))
            }
            fatalError("interruption accepted")
        } catch Interrupted.disconnected { checks += 1 }
        try unchanged()
        try check(Data(contentsOf: save("recovery.bin")) == payload, "save succeeds after interruption")

        let approved = Approval()
        approved.resolve(true)
        approved.resolve(false)
        try check(approved.wait(timeout: .now()), "first approval wins")
        let declined = Approval()
        declined.resolve(false)
        declined.resolve(true)
        try check(!declined.wait(timeout: .now()), "first decline wins")
        let expired = Approval()
        try check(!expired.wait(timeout: .now() + .milliseconds(10)), "unanswered offer expires")
        expired.resolve(true)
        try check(!expired.wait(timeout: .now()), "late approval cannot revive timeout")
        let asynchronous = Approval()
        DispatchQueue.global().async { asynchronous.resolve(true) }
        try check(asynchronous.wait(timeout: .now() + .seconds(2)), "waiting approval wakes on reply")
        print("PASS: \(checks) Mac baseline assertions")
    }
}
