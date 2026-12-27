import CryptoKit
import Foundation

/// One recoverable outgoing batch, independent of optional transfer history.
struct OutgoingBatch: Codable {
    struct Source: Codable {
        var bookmark: Data
        var path: String
    }
    let transferId: String
    let manifestHash: String
    let files: [TransferManifest.File]
    var sources: [Source]
    let senderId: String
    let destinationPin: String
    let destinationName: String
    var receiverKey: Data?
    let created: Date
    var receipts: [String: Data] = [:]
    var state = "interrupted"
    var streamTags: [String]?
    var manifest: TransferManifest {
        get throws {
            let local = try TransferManifest(files.map(\.object), hash: manifestHash, localStream: streamTags != nil || StreamingOffer.enabled)
            guard let streamTags else { return local }
            return try TransferManifest(local: local, tags: streamTags)
        }
    }
    var complete: Bool { receipts.count == files.count }
    var savedBytes: Int64 { files.filter { receipts[$0.fileId] != nil }.reduce(0) { $0 + $1.size } }
    func checkRetention(now: Date = Date()) throws {
        guard now >= created, now.timeIntervalSince(created) < 7 * 86400 else {
            throw TransferFailure(410, "transfer-expired")
        }
    }
    #if os(iOS)
    static let bookmarkOptions: URL.BookmarkCreationOptions = [.minimalBookmark]
    static let resolveOptions: URL.BookmarkResolutionOptions = [.withoutUI]
    #else
    static let bookmarkOptions: URL.BookmarkCreationOptions = [.withSecurityScope]
    static let resolveOptions: URL.BookmarkResolutionOptions = [.withSecurityScope, .withoutUI]
    #endif
    static func prepare(_ urls: [URL], senderId: String, destinationPin: String, destinationName: String) throws -> Self {
        let manifest = try TransferManifest.prepare(urls, localStream: StreamingOffer.enabled)
        let sources = try urls.map { url in
            try Task.checkCancellation()
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            return Source(bookmark: try url.bookmarkData(options: bookmarkOptions, includingResourceValuesForKeys: nil, relativeTo: nil), path: url.path)
        }
        return Self(transferId: try TrustWire.random(), manifestHash: manifest.hash, files: manifest.files,
                    sources: sources, senderId: senderId, destinationPin: destinationPin, destinationName: destinationName, created: Date())
    }
    func source(at index: Int) throws -> URL {
        var stale = false
        let url = try URL(resolvingBookmarkData: sources[index].bookmark, options: Self.resolveOptions,
                          relativeTo: nil, bookmarkDataIsStale: &stale)
        // A moved source can still resolve; content is checked before any upload.
        return url
    }
}

final class OutgoingRecovery {
    let url: URL
    init(url: URL) { self.url = url }
    static var defaultURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        #if QUICKDROP_COMMUNITY
        return base.appendingPathComponent("QuickDrop Community/outgoing-v2.json")
        #else
        return base.appendingPathComponent("QuickDrop/outgoing-v2.json")
        #endif
    }
    func load() throws -> OutgoingBatch? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let batch = try JSONDecoder().decode(OutgoingBatch.self, from: Data(contentsOf: url))
        let manifest = try batch.manifest
        try TrustWire.nonce(batch.transferId)
        guard batch.sources.count == batch.files.count,
              Set(batch.receipts.keys).isSubset(of: Set(batch.files.map(\.fileId))) else { throw TrustWire.Failure.invalidMessage }
        if !batch.receipts.isEmpty {
            guard let key = batch.receiverKey else { throw TrustWire.Failure.invalidMessage }
            for (index, file) in batch.files.enumerated() {
                if let receipt = batch.receipts[file.fileId] {
                    try PhoneUpload.validateReceipt(receipt, metadata: file, manifestHash: manifest.hash,
                        transferId: batch.transferId, sessionId: nil, receiverKey: key, senderId: batch.senderId,
                        sourceTag: batch.streamTags?[index])
                }
            }
        }
        return batch
    }
    func save(_ batch: OutgoingBatch) throws {
        let directory = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        try JSONEncoder().encode(batch).write(to: url, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.synchronize()
        let descriptor = open(directory.path, O_RDONLY)
        guard descriptor >= 0 else { throw TransferFailure(507, "recovery-write-failed") }
        defer { close(descriptor) }
        guard fsync(descriptor) == 0 else { throw TransferFailure(507, "recovery-write-failed") }
    }
}

struct TransferMeter {
    let total: Int64
    private(set) var saved: Int64
    private(set) var current: Int64 = 0
    private var started: TimeInterval
    private var transmitted: Int64 = 0
    init(total: Int64, saved: Int64, now: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        self.total = total; self.saved = saved; self.started = now
    }
    mutating func update(_ bytes: Int64, size: Int64) {
        let next = min(size, max(current, bytes))
        transmitted += next - current
        current = next
    }
    mutating func finish(size: Int64) { saved += size; current = 0 }
    var fraction: Double { total == 0 ? 0 : min(1, Double(saved + current) / Double(total)) }
    func speed(now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Double {
        Double(transmitted) / max(0.001, now - started)
    }
    func eta(now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> TimeInterval? {
        let rate = speed(now: now)
        return rate > 0 ? Double(max(0, total - saved - current)) / rate : nil
    }
}

/// Receiver recovery never changes the user's availability preference.
struct AvailabilityRecovery {
    var paused: Bool
    var sleeping = false
    var online = true
    var shouldRun: Bool { !paused && !sleeping && online }
}
