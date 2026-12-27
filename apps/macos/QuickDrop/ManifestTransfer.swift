import CryptoKit
import Foundation

/// Strict v2 metadata shared by the sender and receiver; v1 stays unchanged.
struct TransferManifest {
    struct File: Codable {
        let digest: String
        let fileId: String
        let name: String
        let size: Int64
        var basename: String { String(data: try! TrustWire.decode(name), encoding: .utf8)! }
        var object: [String: Any] { ["digest": digest, "fileId": fileId, "name": name, "size": size] }
    }
    let files: [File]
    let hash: String
    var tags: [String] = []
    var streaming: Bool { !tags.isEmpty }
    var receiptOperation: String { streaming ? "stream-receipts" : "receipts" }
    var streamFiles: [[String: Any]] {
        zip(files, tags).map { file, tag in
            ["fileId": file.fileId, "name": file.name, "maxSize": file.size, "sourceTag": tag,
             "length": ["kind": "known", "value": file.size] as [String: Any]]
        }
    }
    init(stream: StreamingOffer) throws {
        files = try stream.files.map {
            guard let size = $0.size else { throw TransferFailure(413, "stream-limit") }
            return File(digest: "", fileId: $0.fileId, name: TrustWire.encode(Data($0.name.utf8)), size: size)
        }
        tags = stream.files.map(\.sourceTag)
        hash = stream.manifestHash
    }
    init(local: TransferManifest, tags: [String]) throws {
        guard local.files.count == tags.count else { throw TrustWire.Failure.invalidMessage }
        for tag in tags { try TrustWire.nonce(tag) }
        var copy = local
        copy.tags = tags
        files = local.files
        self.tags = tags
        hash = try TrustWire.hash(TrustWire.canonical(["files": copy.streamFiles, "mode": StreamingOffer.mode]))
    }
    var total: Int64 { files.reduce(0) { $0 + $1.size } }
    static func integer(_ value: Any?) throws -> Int64 {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
              String(cString: n.objCType) != "d", n.int64Value >= 0, n.int64Value <= 9_007_199_254_740_991 else {
            throw TrustWire.Failure.invalidMessage
        }
        return n.int64Value
    }
    init(_ raw: Any?, hash: String, localStream: Bool = false) throws {
        guard let array = raw as? [[String: Any]], (1...10_000).contains(array.count) else { throw TransferFailure(413, "manifest-limit") }
        var parsed: [File] = []
        var ids = Set<String>()
        var total: Int64 = 0
        for item in array {
            guard Set(item.keys) == ["digest", "fileId", "name", "size"],
                  let digest = item["digest"] as? String, Self.isHash(digest),
                  let id = item["fileId"] as? String, let name = item["name"] as? String else { throw TrustWire.Failure.invalidMessage }
            try TrustWire.nonce(id)
            _ = try Self.safeBasename(name)
            guard ids.insert(id).inserted else { throw TrustWire.Failure.invalidMessage }
            let size = try Self.integer(item["size"])
            guard size <= (localStream ? StreamingOffer.maxFileBytes : 1_073_741_824),
                  total <= (localStream ? StreamingOffer.maxBatchBytes : 10_737_418_240) - size else { throw TransferFailure(413, "manifest-limit") }
            total += size
            parsed.append(File(digest: digest, fileId: id, name: name, size: size))
        }
        let encoded = try JSONSerialization.data(withJSONObject: array, options: [.sortedKeys, .withoutEscapingSlashes])
        guard Self.isHash(hash), TrustWire.hash(encoded) == hash else { throw TrustWire.Failure.invalidMessage }
        self.files = parsed
        self.hash = hash
    }
    static func safeBasename(_ name: String) throws -> String {
        let bytes = try TrustWire.decode(name)
        guard (1...255).contains(bytes.count), let basename = String(data: bytes, encoding: .utf8),
              basename != ".", basename != "..", !basename.contains("/"), !basename.contains("\\"),
              basename.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else {
            throw TrustWire.Failure.invalidMessage
        }
        return basename
    }

    static func validateSource(_ url: URL, against file: File) throws {
        let actual = try prepare([url]).files[0]
        guard actual.digest == file.digest, actual.size == file.size, actual.name == file.name else {
            throw TransferFailure(409, "source-changed")
        }
    }
    static func isHash(_ value: String) -> Bool { value.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil }
    static func selectionFailure(_ sizes: [Int?], localStream: Bool = false) -> TransferFailure? {
        guard sizes.count <= 10_000 else { return TransferFailure(413, "count-limit") }
        var total: Int64 = 0
        for case let size? in sizes {
            guard size <= (localStream ? StreamingOffer.maxFileBytes : 1_073_741_824) else { return TransferFailure(413, "file-limit") }
            total += Int64(max(0, size))
            guard total <= (localStream ? StreamingOffer.maxBatchBytes : 10_737_418_240) else { return TransferFailure(413, "batch-limit") }
        }
        return nil
    }

    static func fileSize(_ url: URL) -> Int? {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        return try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize
    }

    static func prepare(_ urls: [URL], localStream: Bool = false) throws -> TransferManifest {
        try Task.checkCancellation()
        guard urls.count <= 10_000 else { throw TransferFailure(413, "count-limit") }
        let sizes = try urls.map { url in
            try Task.checkCancellation()
            return fileSize(url)
        }
        if let failure = selectionFailure(sizes, localStream: localStream) { throw failure }
        var files: [[String: Any]] = []
        for url in urls {
            try Task.checkCancellation()
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            let input = try FileHandle(forReadingFrom: url)
            defer { try? input.close() }
            guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { throw TrustWire.Failure.invalidMessage }
            var size: Int64 = 0
            var hash = SHA256()
            while let data = try input.read(upToCount: 65536), !data.isEmpty {
                try Task.checkCancellation()
                size += Int64(data.count)
                guard size <= (localStream ? StreamingOffer.maxFileBytes : 1_073_741_824) else { throw TransferFailure(413, "file-limit") }
                hash.update(data: data)
            }
            files.append(["digest": hash.finalize().map { String(format: "%02x", $0) }.joined(),
                          "fileId": try TrustWire.random(), "name": TrustWire.encode(Data(url.lastPathComponent.utf8)), "size": size])
        }
        let bytes = try JSONSerialization.data(withJSONObject: files, options: [.sortedKeys, .withoutEscapingSlashes])
        return try TransferManifest(files, hash: TrustWire.hash(bytes), localStream: localStream)
    }
}

struct TransferFailure: LocalizedError {
    let status: Int
    let code: String
    init(_ status: Int, _ code: String) { self.status = status; self.code = code }
    var errorDescription: String? {
        switch code {
        case "insufficient-storage": return "Free space in Downloads, then send again."
        case "source-unavailable": return "The original file is unavailable. Use Locate original to restore access, then retry."
        case "source-changed": return "The source changed. Restore the original file before retrying, or review saved files before starting a new transfer."
        case "recovery-required": return "A previous save needs local recovery before this transfer can continue."
        case "file-limit": return "Each file must be 1 GiB or smaller."
        case "count-limit": return "Choose at most 10,000 files at a time."
        case "batch-limit": return "Selection exceeds 10 GiB (10.74 GB). Send fewer files at a time."
        case "manifest-limit": return "The selection or its file details exceed the transfer limits. Choose fewer files."
        case "transfer-expired": return "This transfer's recovery window has expired. Review saved files before starting a new transfer."
        default: return "The transfer could not continue. Check the receiving device before sending again."
        }
    }
}

/// Callback and expiry race through one atomic decision. No modal loop or blocked network thread.
final class ConsentDecision: @unchecked Sendable {
    private let lock = NSLock()
    private var result: String?
    private var continuation: CheckedContinuation<String, Never>?
    private var callback: (() -> Void)?
    var onResolve: (() -> Void)? {
        get { lock.withLock { callback } }
        set {
            lock.lock()
            if result != nil { lock.unlock(); newValue?() }
            else { callback = newValue; lock.unlock() }
        }
    }
    var resolved: Bool { lock.withLock { result != nil } }
    func resolve(_ value: String) {
        lock.lock()
        guard result == nil else { lock.unlock(); return }
        result = value
        let waiter = continuation
        continuation = nil
        let callback = self.callback
        self.callback = nil
        lock.unlock()
        waiter?.resume(returning: value)
        callback?()
    }
    func value() async -> String {
        await withCheckedContinuation { waiter in
            lock.lock()
            if let result { lock.unlock(); waiter.resume(returning: result) }
            else { continuation = waiter; lock.unlock() }
        }
    }
}

struct IncomingConsent: Identifiable {
    let id: String
    let sender: String
    let deviceId: String
    let manifest: TransferManifest
    let remainingBytes: Int64
    let savedCount: Int
    let storageUnknown: Bool
    let decision: ConsentDecision
}

/// Serializes offer/grant/publication state. Recovery evidence is never silently evicted.
final class ManifestReceiver {
    struct Record: Codable {
        let senderId: String
        let receiverId: String
        let receiverKey: Data
        let senderKey: Data
        let transferId: String
        let manifestHash: String
        let files: [TransferManifest.File]
        let created: Date
        var receipts: [String: Data] = [:]
        var journal: [String: String] = [:]
        var expired = false
        var tags: [String]?
    }
    struct Grant {
        let id: String
        let session: MacTrustHandshake.Session
        let transferId: String
        let manifestHash: String
        let deadline: TimeInterval
    }
    struct Offer {
        let consent: IncomingConsent
        let session: MacTrustHandshake.Session
        let transferId: String
        let key: String
        let deadline: TimeInterval
    }
    struct Progress: Sendable {
        let grantId: String
        let sender: String
        let bytes: Int64
        let total: Int64
        var name = ""
        var index = 0
        var count = 0
        var speed: Int64 = 0
    }
    var onBatchSaved: (@Sendable (String, [TransferManifest.File], URL) -> Void)?
    private struct StreamActivity {
        let key: String
        let start: TimeInterval
        let base: Int64
        var updated: TimeInterval
        var progress: Progress
    }
    private var streams: [String: StreamActivity] = [:]
    private var streamKeys: [String: String] = [:] // Accessible while the writer holds lock.
    private func clearStream(_ id: String) {
        guard streams.removeValue(forKey: id) != nil else { return }
        _ = stateLock.withLock { streamKeys.removeValue(forKey: id) }
        onProgress?(streams.values.max { $0.updated < $1.updated }?.progress)
    }
    private func checkInactivity(_ id: String) {
        DispatchQueue.global().asyncAfter(deadline: .now() + 30) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            defer { self.lock.unlock() }
            guard let activity = self.streams[id] else { return }
            if self.clock() - activity.updated >= 30 { self.clearStream(id) }
            else { self.checkInactivity(id) }
        }
    }
    var onSenderCancelled: (@Sendable (String) -> Void)?
    var onProgress: (@Sendable (Progress?) -> Void)?
    private var activeWrite: (grantId: String, key: String)?
    func stopReceiving(_ id: String) {
        let stream = stateLock.withLock { () -> String? in
            if let activeWrite, activeWrite.grantId == id { cancelled.insert(activeWrite.key) }
            guard let key = streamKeys[id] else { return nil }
            cancelled.insert(key)
            return key
        }
        if let stream {
            DispatchQueue.global().async {
                self.lock.lock()
                defer { self.lock.unlock() }
                guard self.stateLock.withLock({ self.cancelled.contains(stream) }) else { return }
                try? self.discardStream(stream)
            }
        }
    }

    private let lock = NSRecursiveLock()
    private let identity: MacSigningIdentity
    private let trust: MacTrustHandshake
    private let directory: URL
    private let recovery: URL
    private let capacity: () -> Int64?
    private let clock: () -> TimeInterval
    private var records: [String: Record]
    private var grants: [String: Grant] = [:]
    // Protected by stateLock so cancellation never waits for publication/storage IO.
    private var offers: [String: Offer] = [:]
    private let stateLock = NSLock()
    private var stopped = false
    private var revokedPeers = Set<String>()
    private var cancelled = Set<String>()
    private var writes = Set<String>()

    init(identity: MacSigningIdentity, trust: MacTrustHandshake, directory: URL, recovery: URL,
         capacity: (() -> Int64?)? = nil,
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) throws {
        self.identity = identity; self.trust = trust; self.directory = directory; self.recovery = recovery; self.clock = clock
        self.capacity = capacity ?? { (try? directory.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey]))?.volumeAvailableCapacityForImportantUsage }
        if FileManager.default.fileExists(atPath: recovery.path) {
            records = try JSONDecoder().decode([String: Record].self, from: Data(contentsOf: recovery))
        } else { records = [:] }
    }
    // Called under the receiver lock, before issuing the first upload grant.
    // Never block menu startup or discovery on macOS Downloads permission.
    private var needsCleanup = true
    private let startedAt = Date()
    private func cleanInterruptedStaging() throws {
        guard needsCleanup else { return }
        for url in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            where url.lastPathComponent.hasPrefix(".quickdrop-") && UUID(uuidString: String(url.lastPathComponent.dropFirst(11))) != nil {
            let info = try url.resourceValues(forKeys: [.creationDateKey, .isDirectoryKey, .isSymbolicLinkKey])
            guard info.isDirectory == true, info.isSymbolicLink != true,
                  let created = info.creationDate, created <= startedAt else { continue }
            try FileManager.default.removeItem(at: url)
        }
        needsCleanup = false
        // A journal without a receipt is deliberately retained as recovery-required.
    }
    private func persist() throws {
        try FileManager.default.createDirectory(at: recovery.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(records).write(to: recovery, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: recovery.path)
        let handle = try FileHandle(forWritingTo: recovery)
        defer { try? handle.close() }
        try handle.synchronize()
        let descriptor = open(recovery.deletingLastPathComponent().path, O_RDONLY)
        guard descriptor >= 0 else { throw TransferFailure(507, "recovery-write-failed") }
        defer { close(descriptor) }
        guard fsync(descriptor) == 0 else { throw TransferFailure(507, "recovery-write-failed") }
    }
    func session(_ envelope: Data, operation: String) throws -> (MacTrustHandshake.Session, [String: Any]) {
        let outer = try TrustWire.parse(envelope, keys: ["payload", "signature"])
        guard let encoded = outer["payload"] as? String else { throw TrustWire.Failure.invalidMessage }
        let payload = try TrustWire.decode(encoded)
        guard let object = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
              try TrustWire.canonical(object) == payload else { throw TrustWire.Failure.invalidMessage }
        guard let id = object["sessionId"] as? String, let session = trust.session(id) else { throw TransferFailure(401, "invalid-session") }
        guard session.clipboardOnly == (operation == "clipboard") else { throw TransferFailure(401, "invalid-session") }
        _ = try TrustWire.open(envelope, operation: operation, key: session.peerKey)
        return (session, object)
    }
    private func check(_ session: MacTrustHandshake.Session) throws {
        guard stateLock.withLock({ !stopped && !revokedPeers.contains(session.peerId) }), trust.session(session.id) != nil else { throw TransferFailure(401, "invalid-session") }
    }
    private func space(_ required: Int64) throws -> Bool {
        guard let available = capacity() else { return true }
        guard available >= required + 67_108_864 else { throw TransferFailure(507, "insufficient-storage") }
        return false
    }
    private func retained(_ key: String) throws {
        guard var record = records[key] else { return }
        if record.expired || Date() < record.created || Date().timeIntervalSince(record.created) >= 604800 {
            record.expired = true; records[key] = record; try persist()
            throw TransferFailure(410, "transfer-expired")
        }
    }
    func begin(_ body: Data, streaming: Bool = false) throws -> Offer {
        lock.lock(); defer { lock.unlock() }
        let (session, fields) = try session(body, operation: streaming ? "stream-offers" : "offers")
        if trust.session(session.id) != nil { _ = stateLock.withLock { revokedPeers.remove(session.peerId) } }
        try check(session)
        guard streaming || Set(fields.keys) == ["files", "manifestHash", "sessionId", "transferId"],
              let transfer = fields["transferId"] as? String, let hash = fields["manifestHash"] as? String else { throw TrustWire.Failure.invalidMessage }
        try TrustWire.nonce(transfer)
        let manifest = try streaming ? TransferManifest(stream: StreamingOffer(body: body, senderKey: session.peerKey)) : TransferManifest(fields["files"], hash: hash)
        let key = session.peerId + "." + transfer
        if streaming, let old = grants[session.peerId], old.session.id != session.id,
           old.transferId == transfer, old.manifestHash == hash, records[key]?.tags != nil {
            clearStream(old.id)
            grants.removeValue(forKey: session.peerId)
        }
        if let grant = grants[session.peerId], let record = records[session.peerId + "." + grant.transferId], record.receipts.count == record.files.count {
            grants.removeValue(forKey: session.peerId)
        }
        guard stateLock.withLock({ offers[session.peerId] == nil }), grants[session.peerId].map({ grant in grant.deadline <= clock() || stateLock.withLock { cancelled.contains(session.peerId + "." + grant.transferId) } }) ?? true else { throw TransferFailure(409, "offer-conflict") }
        // Any surviving grant passed the expired/cancelled check above. Remove it before
        // fresh consent clears cancellation, so the old token can never become usable again.
        grants.removeValue(forKey: session.peerId)
        try retained(key)
        if let record = records[key] {
            guard (record.tags != nil) == streaming, record.manifestHash == hash, record.receiverId == identity.deviceId else { throw TransferFailure(409, "manifest-conflict") }
            guard record.journal.isEmpty else { throw TransferFailure(409, "recovery-required") }
        } else {
            guard records.count < 10_000, records.values.filter({ $0.senderId == session.peerId }).count < 1000 else { throw TransferFailure(429, "recovery-capacity") }
        }
        guard stateLock.withLock({ offers.count < 8 }) else { throw TransferFailure(429, "offer-limit") }
        let saved = records[key]?.receipts ?? [:]
        let remaining = manifest.files.filter { saved[$0.fileId] == nil }.reduce(Int64(0)) { $0 + $1.size }
        let unknown = try space(remaining)
        let consent = IncomingConsent(id: try TrustWire.random(), sender: session.peerName, deviceId: session.peerId,
            manifest: manifest, remainingBytes: remaining, savedCount: saved.count, storageUnknown: unknown, decision: ConsentDecision())
        let offer = Offer(consent: consent, session: session, transferId: transfer, key: key, deadline: min(clock() + 60, session.deadline))
        stateLock.withLock {
            // Only registering a new consent request can clear an earlier cancellation.
            cancelled.remove(key)
            offers[session.peerId] = offer
        }
        return offer
    }
    func finish(_ offer: Offer, decision: String) throws -> (Int, Data) {
        lock.lock(); defer { lock.unlock() }
        defer {
            stateLock.withLock {
                if offers[offer.session.peerId]?.consent.id == offer.consent.id { offers.removeValue(forKey: offer.session.peerId) }
            }
        }
        try check(offer.session)
        var fields: [String: Any] = ["manifestHash": offer.consent.manifest.hash, "sessionId": offer.session.id, "transferId": offer.transferId]
        guard stateLock.withLock({ offers[offer.session.peerId]?.consent.id == offer.consent.id && !cancelled.contains(offer.key) }) else { throw TransferFailure(403, "offer-revoked") }
        let streaming = offer.consent.manifest.streaming
        if streaming { fields["mode"] = StreamingOffer.mode }
        let decision = clock() >= offer.deadline ? "expired" : decision
        guard decision == "accepted" else {
            if streaming { try discardStream(offer.key) }
            fields["decision"] = decision == "expired" ? "expired" : "declined"
            return (403, try sign(streaming ? "stream-decision" : "offers", fields))
        }
        try cleanInterruptedStaging()
        try check(offer.session)
        guard clock() < offer.deadline else { throw TransferFailure(403, "offer-expired") }
        _ = try space(offer.consent.remainingBytes)
        if records[offer.key] == nil {
            guard records.count < 10_000, records.values.filter({ $0.senderId == offer.session.peerId }).count < 1000 else { throw TransferFailure(429, "recovery-capacity") }
            records[offer.key] = Record(senderId: offer.session.peerId, receiverId: identity.deviceId, receiverKey: identity.publicKey,
                                      senderKey: offer.session.peerKey, transferId: offer.transferId,
                                      manifestHash: offer.consent.manifest.hash, files: offer.consent.manifest.files, created: Date(),
                                      tags: streaming ? offer.consent.manifest.tags : nil)
            try persist()
        }
        let seconds = min(900, Int(offer.session.deadline - clock()))
        guard seconds > 0 else { throw TransferFailure(401, "session-expired") }
        let grant = Grant(id: try TrustWire.random(), session: offer.session, transferId: offer.transferId,
                          manifestHash: offer.consent.manifest.hash, deadline: clock() + Double(seconds))
        try stateLock.withLock {
            // Cancel can arrive while storage checks/persistence hold the receiver lock.
            // Grant commit and cancellation must have one ordering under the state lock.
            guard offers[offer.session.peerId]?.consent.id == offer.consent.id,
                  !cancelled.contains(offer.key), !stopped,
                  !revokedPeers.contains(offer.session.peerId) else { throw TransferFailure(403, "offer-revoked") }
            grants[offer.session.peerId] = grant
        }
        fields["expiresIn"] = seconds; fields["grantId"] = grant.id
        if streaming { fields["chunkMax"] = 1_048_576 }
        return (201, try sign(streaming ? "stream-approved" : "offers", fields))
    }
    func upload(_ proof: Data, length: Int64, next: () throws -> Data?) throws -> (Int, Data, URL?) {
        let (session, fields) = try session(proof, operation: "files")
        let slot = session.peerId + "." + (fields["transferId"] as? String ?? "") + "." + (fields["fileId"] as? String ?? "")
        guard stateLock.withLock({ writes.insert(slot).inserted }) else { throw TransferFailure(409, "write-conflict") }
        defer { _ = stateLock.withLock { writes.remove(slot) } }
        guard lock.try() else { throw TransferFailure(409, "write-conflict") }
        defer { lock.unlock() }
        try check(session)
        guard Set(fields.keys) == ["fileId", "grantId", "manifestHash", "sessionId", "transferId"],
              let grant = grants[session.peerId], grant.session.id == session.id, grant.deadline > clock(),
              fields["grantId"] as? String == grant.id, fields["transferId"] as? String == grant.transferId,
              fields["manifestHash"] as? String == grant.manifestHash, let fileId = fields["fileId"] as? String else { throw TransferFailure(401, "invalid-grant") }
        let key = session.peerId + "." + grant.transferId
        try retained(key)
        guard var record = records[key], record.tags == nil, let file = record.files.first(where: { $0.fileId == fileId }), length == file.size else { throw TransferFailure(400, "invalid-file") }
        if let receipt = record.receipts[fileId] { return (200, receipt, nil) }
        guard record.journal[fileId] == nil else { throw TransferFailure(409, "recovery-required") }
        guard !stateLock.withLock({ cancelled.contains(key) }) else { throw TransferFailure(401, "grant-revoked") }
        let otherBytes = record.files.filter { $0.fileId != fileId && record.receipts[$0.fileId] == nil }.reduce(Int64(0)) { $0 + $1.size }
        _ = try space(file.size + otherBytes)
        let receipt = try sign("receipt", ["digest": file.digest, "fileId": fileId, "manifestHash": grant.manifestHash,
            "receiverId": identity.deviceId, "senderId": session.peerId, "sessionId": session.id,
            "size": file.size, "status": "saved", "transferId": grant.transferId])
        // Journal before publication. An interrupted/failed receipt commit stays fail-closed on restart.
        let total = record.files.reduce(Int64(0)) { $0 + $1.size }
        stateLock.withLock { activeWrite = (grant.id, key) }
        defer {
            stateLock.withLock { activeWrite = nil }
            onProgress?(streams.values.first?.progress)
        }
        var lastUpdate = ProcessInfo.processInfo.systemUptime
        func report(_ outstanding: Int64) {
            onProgress?(Progress(grantId: grant.id, sender: session.peerName,
                                 bytes: total - otherBytes - outstanding, total: total))
        }
        report(length)
        var journaled = false
        var published = false
        do {
            let url = try ReceivedFileStore(directory: directory).save(named: file.basename, expectedSize: length,
                expectedDigestBytes: Data(stride(from: 0, to: 64, by: 2).map { offset in
                    UInt8(file.digest.dropFirst(offset).prefix(2), radix: 16)!
                }), beforePublish: { destination in
                    try self.check(session)
                    guard !self.stateLock.withLock({ self.cancelled.contains(key) }) else { throw TransferFailure(401, "grant-revoked") }
                    guard grant.deadline > self.clock() else { throw TransferFailure(401, "grant-expired") }
                    record.journal[fileId] = destination.path
                    self.records[key] = record; try self.persist(); journaled = true
                }, validateWrite: { outstanding in
                    try self.check(session)
                    guard !self.stateLock.withLock({ self.cancelled.contains(key) }) else { throw TransferFailure(401, "grant-revoked") }
                    guard grant.deadline > self.clock() else { throw TransferFailure(401, "grant-expired") }
                    _ = try self.space(outstanding + otherBytes)
                    let now = ProcessInfo.processInfo.systemUptime
                    if outstanding == 0 || now - lastUpdate >= 0.1 {
                        lastUpdate = now
                        report(outstanding)
                    }
                }, publish: { partial, destination in
                    try self.trust.withSession(session.id) {
                        try self.stateLock.withLock {
                            guard !self.stopped, !self.revokedPeers.contains(session.peerId), !self.cancelled.contains(key),
                                  grant.deadline > self.clock() else { throw TransferFailure(401, "grant-revoked") }
                            try FileManager.default.linkItem(at: partial, to: destination)
                        }
                    }
                }, nextChunk: next)
            published = true
            record.receipts[fileId] = receipt; record.journal.removeValue(forKey: fileId)
            records[key] = record
            try persist()
            return (201, receipt, url)
        } catch {
            if published {
                // Never return an in-memory success if its durable commit failed.
                records[key]?.receipts.removeValue(forKey: fileId)
                records[key]?.journal[fileId] = "publication-outcome-uncertain"
            }
            if journaled && !published {
                // Retain journal if a final path exists; otherwise safely retry the unfinished file.
                if let path = records[key]?.journal[fileId], !FileManager.default.fileExists(atPath: path) {
                    records[key]?.journal.removeValue(forKey: fileId); try? persist()
                }
            }
            throw error
        }
    }
    private var stages: [String: (String, StagedStream)] = [:]

    private func streamDirectory(_ key: String, _ file: TransferManifest.File) -> URL {
        let slot = TrustWire.hash(Data((identity.deviceId + "." + key + "." + file.fileId).utf8))
        return recovery.deletingLastPathComponent().appendingPathComponent("stream-" + slot)
    }

    private func discardStream(_ key: String, cancelledBy sender: String? = nil) throws {
        guard let record = records[key], record.tags != nil else { return }
        if let sender, streams.values.contains(where: { $0.key == key }) {
            onSenderCancelled?(sender)
        }
        for (id, item) in streams where item.key == key { clearStream(id) }
        stages.removeValue(forKey: key)
        let manager = FileManager.default
        for file in record.files where record.receipts[file.fileId] == nil {
            let path = streamDirectory(key, file)
            if manager.fileExists(atPath: path.path), !manager.fileExists(atPath: path.appendingPathComponent("publication").path) {
                try manager.removeItem(at: path)
            }
        }
    }

    func stream(_ body: Data, operation: String, length: Int = 0,
                read: () throws -> Data = { Data() }) throws -> (Int, Data, URL?) {
        let (session, fields) = try session(body, operation: operation)
        guard let transfer = fields["transferId"] as? String else { throw TrustWire.Failure.invalidMessage }
        try TrustWire.nonce(transfer)
        let key = session.peerId + "." + transfer
        guard lock.try() else { throw TransferFailure(409, "write-conflict") }
        defer { lock.unlock() }
        try check(session)
        try retained(key)
        guard let record = records[key], let tags = record.tags, tags.count == record.files.count,
              record.receiverKey == identity.publicKey, record.senderKey == session.peerKey,
              fields["manifestHash"] as? String == record.manifestHash else { throw TransferFailure(409, "manifest-conflict") }
        let grant = grants[session.peerId]
        func valid() throws {
            try check(session)
            guard let grant, grant.session.id == session.id, grant.transferId == transfer,
                  grant.manifestHash == record.manifestHash, grant.deadline > clock(),
                  fields["grantId"] as? String == grant.id,
                  !stateLock.withLock({ cancelled.contains(key) }) else { throw TransferFailure(401, "expired-grant") }
        }
        func binding(_ file: TransferManifest.File) -> StagedStream.Grant {
            StagedStream.Grant(senderKey: session.peerKey, sessionId: session.id, transferId: transfer,
                               manifestHash: record.manifestHash, fileId: file.fileId, grantId: grant?.id ?? "")
        }
        func path(_ file: TransferManifest.File) -> URL {
            streamDirectory(key, file)
        }
        func published(_ file: TransferManifest.File) -> Bool {
            FileManager.default.fileExists(atPath: path(file).appendingPathComponent("publication").path)
        }
        if operation == "stream-receipts" {
            _ = try StreamingControl.receiptsRequest.open(body, key: session.peerKey)
            let start = Int(try TransferManifest.integer(fields["startIndex"]))
            guard start <= record.files.count else { throw TrustWire.Failure.invalidMessage }
            let end = min(start + 100, record.files.count)
            var entries = [[String: Any]]()
            for i in start..<end {
                let file = record.files[i]
                if published(file) {
                    let stage = try StagedStream(directory: path(file), maxBytes: file.size)
                    records[key]?.receipts[file.fileId] = try stage.savedReceipt(grant: binding(file), sourceTag: tags[i], receiver: identity)
                }
                if let receipt = records[key]?.receipts[file.fileId] {
                    entries.append(try TrustWire.parse(receipt, keys: ["payload", "signature"]))
                }
            }
            try persist()
            var reply = fields
            reply["nextIndex"] = end
            reply["receipts"] = entries
            return (200, try sign(operation, reply), nil)
        }
        guard let i = record.files.firstIndex(where: { $0.fileId == fields["fileId"] as? String }) else {
            throw TransferFailure(409, "unknown-file")
        }
        let file = record.files[i]
        if operation == "stream-chunks" || (operation == "stream-finish" && !published(file)) { try valid() }
        guard record.receipts[file.fileId] != nil || record.files.firstIndex(where: { record.receipts[$0.fileId] == nil }) == i else {
            throw TransferFailure(409, "checkpoint-conflict")
        }
        let slot = binding(file)
        let stage: StagedStream
        if let cached = stages[key], cached.0 == file.fileId { stage = cached.1 }
        else { stage = try StagedStream(directory: path(file), maxBytes: file.size) }
        func report(_ offset: Int64, received: Int) {
            guard let grant else { return }
            let total = record.files.reduce(Int64(0)) { $0 + $1.size }
            let saved = record.files.reduce(Int64(0)) { $0 + (record.receipts[$1.fileId] == nil ? 0 : $1.size) }
            let now = clock()
            var value = Progress(grantId: grant.id, sender: session.peerName, bytes: saved + offset, total: total,
                                 name: file.basename, index: i + 1, count: record.files.count)
            var activity = streams[grant.id] ?? StreamActivity(key: key, start: now, base: value.bytes - Int64(received),
                                                               updated: now, progress: value)
            if streams[grant.id] == nil {
                stateLock.withLock { streamKeys[grant.id] = key }
                checkInactivity(grant.id)
            }
            if now - activity.start >= 0.5 {
                value.speed = Int64(Double(max(0, value.bytes - activity.base)) / (now - activity.start))
            }
            activity.progress = value
            activity.updated = now
            streams[grant.id] = activity
            onProgress?(value)
        }
        var failedWrite = false
        defer { if failedWrite { clearStream(slot.grantId) } }
        switch operation {
        case "stream-status":
            return (200, try stage.statusSigned(body, grant: slot, sourceTag: tags[i], receiver: identity), nil)
        case "stream-chunks":
            failedWrite = true
            _ = try space(file.size - stage.status().offset)
            stages.removeValue(forKey: key)
            let ack = try stage.appendSigned(body, contentLength: length, grant: slot, receiver: identity, read: read, validate: valid)
            stages[key] = (file.fileId, stage)
            report(try stage.status().offset, received: length)
            failedWrite = false
            return (200, ack, nil)
        case "stream-finish":
            if !published(file) {
                failedWrite = true
                report(try stage.status().offset, received: 0)
            }
            stages.removeValue(forKey: key)
            var output: URL?
            let result = try stage.finishSigned(body, grant: slot, sourceTag: tags[i], declaredSize: file.size,
                                                receiver: identity, validate: valid) { source, _, _ in
                output = try ReceivedFileStore(directory: directory).publishVerified(source, named: file.basename, validate: valid)
            }
            records[key]?.receipts[file.fileId] = result.1
            try persist()
            failedWrite = false
            if let output, records[key]?.receipts.count == record.files.count {
                onBatchSaved?(session.peerName, record.files, output)
                clearStream(slot.grantId)
            }
            return (result.0, result.1, output)
        default: throw TrustWire.Failure.invalidMessage
        }
    }

    func control(_ body: Data, operation: String) throws -> Data {
        let (session, fields) = try session(body, operation: operation)
        try check(session)
        guard let transfer = fields["transferId"] as? String else { throw TrustWire.Failure.invalidMessage }
        try TrustWire.nonce(transfer)
        let key = session.peerId + "." + transfer
        if operation == "cancel" {
            guard Set(fields.keys) == ["sessionId", "transferId"] else { throw TrustWire.Failure.invalidMessage }
            let pending = stateLock.withLock { () -> Offer? in
                cancelled.insert(key)
                guard offers[session.peerId]?.transferId == transfer else { return nil }
                return offers.removeValue(forKey: session.peerId)
            }
            pending?.consent.decision.resolve("declined")
            if lock.try() {
                defer { lock.unlock() }
                if grants[session.peerId]?.transferId == transfer { grants.removeValue(forKey: session.peerId) }
                try discardStream(key, cancelledBy: session.peerName)
            } else {
                DispatchQueue.global().async {
                    self.lock.lock()
                    defer { self.lock.unlock() }
                    guard self.stateLock.withLock({ self.cancelled.contains(key) }) else { return }
                    try? self.discardStream(key, cancelledBy: session.peerName)
                }
            }
            return try sign("cancel", fields)
        }
        lock.lock(); defer { lock.unlock() }
        try check(session)
        try retained(key)
        guard Set(fields.keys) == ["manifestHash", "sessionId", "startIndex", "transferId"], let record = records[key], record.tags == nil,
              record.receiverId == identity.deviceId, fields["manifestHash"] as? String == record.manifestHash else { throw TransferFailure(409, "manifest-conflict") }
        let start = try TransferManifest.integer(fields["startIndex"])
        guard start <= record.files.count else { throw TrustWire.Failure.invalidMessage }
        let end = min(Int(start) + 100, record.files.count)
        let receipts = try record.files[Int(start)..<end].compactMap { file -> [String: Any]? in
            guard let body = record.receipts[file.fileId] else { return nil }
            return try TrustWire.parse(body, keys: ["payload", "signature"])
        }
        return try sign("receipts", ["manifestHash": record.manifestHash, "nextIndex": end, "receipts": receipts,
            "sessionId": session.id, "startIndex": start, "transferId": transfer])
    }
    /// Wait off the UI thread for publication/receipt commits before reopening the same recovery file.
    func whenStopped(_ completion: @escaping @Sendable () -> Void) {
        revoke()
        DispatchQueue.global().async {
            self.lock.lock()
            self.lock.unlock()
            completion()
        }
    }

    func revoke(_ ids: Set<String>? = nil) {
        stateLock.withLock {
            if let ids { revokedPeers.formUnion(ids) } else { stopped = true }
        }
        // Revocation is visible to staging immediately; never block the main thread on disk/network IO.
        DispatchQueue.global().async {
            self.lock.lock(); defer { self.lock.unlock() }
            let pending = self.stateLock.withLock { Array(self.offers.values) }
            for offer in pending where ids == nil || ids!.contains(offer.session.peerId) && self.trust.session(offer.session.id) == nil {
                self.stateLock.withLock {
                    if self.offers[offer.session.peerId]?.consent.id == offer.consent.id { self.offers.removeValue(forKey: offer.session.peerId) }
                }
                offer.consent.decision.resolve("declined")
            }
            for (peer, grant) in self.grants where ids == nil || ids!.contains(peer) {
                self.clearStream(grant.id)
            }
            self.grants = self.grants.filter { ids != nil && (!ids!.contains($0.key) || self.trust.session($0.value.session.id) != nil) }
        }
    }
    func sign(_ operation: String, _ fields: [String: Any]) throws -> Data {
        try TrustWire.envelope(operation, payload: TrustWire.canonical(fields), signer: identity)
    }
}

struct StreamingOffer {
    #if os(macOS)
    static let enabled = true
    #else
    static let enabled = false
    #endif
    static let mode = "stream-offset-v1"
    static let maxFileBytes: Int64 = 64 * 1024 * 1024 * 1024
    static let maxBatchBytes = 2 * maxFileBytes

    struct File {
        let fileId: String
        let sourceTag: String
        let name: String
        let size: Int64?
        let maxSize: Int64
    }

    let transferId: String
    let sessionId: String
    let manifestHash: String
    let files: [File]

    init(body: Data, senderKey: Data) throws {
        let payload = try TrustWire.open(body, operation: "stream-offers", key: senderKey)
        let offer = try TrustWire.parse(payload, keys: ["files", "manifestHash", "mode", "sessionId", "transferId"])
        guard offer["mode"] as? String == Self.mode, let rawFiles = offer["files"] as? [[String: Any]],
              let hash = offer["manifestHash"] as? String, let transfer = offer["transferId"] as? String,
              let session = offer["sessionId"] as? String else { throw TrustWire.Failure.invalidMessage }
        try TrustWire.nonce(transfer)
        try TrustWire.nonce(session)
        guard (1...10_000).contains(rawFiles.count) else { throw TransferFailure(413, "stream-limit") }
        var ids = Set<String>()
        var total: Int64 = 0
        files = try rawFiles.map { file in
            guard Set(file.keys) == ["fileId", "length", "maxSize", "name", "sourceTag"],
                  let fileId = file["fileId"] as? String, let sourceTag = file["sourceTag"] as? String,
                  let name = file["name"] as? String, let length = file["length"] as? [String: Any],
                  ids.insert(fileId).inserted else { throw TrustWire.Failure.invalidMessage }
            try TrustWire.nonce(fileId)
            try TrustWire.nonce(sourceTag)
            let maxSize = try TransferManifest.integer(file["maxSize"])
            guard maxSize <= Self.maxFileBytes, maxSize <= Self.maxBatchBytes - total else {
                throw TransferFailure(413, "stream-limit")
            }
            total += maxSize
            let size: Int64?
            switch length["kind"] as? String {
            case "known" where Set(length.keys) == ["kind", "value"]:
                guard try TransferManifest.integer(length["value"]) == maxSize else {
                    throw TrustWire.Failure.invalidMessage
                }
                size = maxSize
            case "unknown" where Set(length.keys) == ["kind"]:
                size = nil
            default:
                throw TrustWire.Failure.invalidMessage
            }
            return File(fileId: fileId, sourceTag: sourceTag, name: try TransferManifest.safeBasename(name),
                        size: size, maxSize: maxSize)
        }
        let manifestBytes = try TrustWire.canonical(["files": rawFiles, "mode": Self.mode])
        guard TrustWire.hash(manifestBytes) == hash else { throw TrustWire.Failure.invalidMessage }
        manifestHash = hash
        transferId = transfer
        sessionId = session
    }
}

/// A single private staged file. Callers authorize the request before opening or changing it.
final class StagedStream {
    struct Checkpoint: Codable, Equatable {
        let id: String
        let offset: Int64
        let prefixDigest: String
    }

    private let lock = NSLock()
    private let directory: URL
    private let payload: URL
    private let journal: URL
    private let maxBytes: Int64
    private var digest = SHA256()
    private var usable = true
    private var committed: Checkpoint

    init(directory: URL, maxBytes: Int64) throws {
        guard (0...StreamingOffer.maxFileBytes).contains(maxBytes) else {
            throw TransferFailure(413, "stream-limit")
        }
        self.directory = directory
        self.maxBytes = maxBytes
        payload = directory.appendingPathComponent("payload")
        journal = directory.appendingPathComponent("checkpoint")
        let manager = FileManager.default
        if !manager.fileExists(atPath: directory.path) {
            try manager.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        }
        let location = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard location.isDirectory == true, location.isSymbolicLink != true else {
            throw TransferFailure(409, "recovery-required")
        }
        if manager.fileExists(atPath: directory.appendingPathComponent("invalid").path) {
            throw TransferFailure(409, "recovery-required")
        }
        if manager.fileExists(atPath: journal.path) {
            let input = try FileHandle(forReadingFrom: journal)
            defer { try? input.close() }
            guard let data = try input.read(upToCount: 4096), data.count < 4096 else {
                throw TransferFailure(409, "recovery-required")
            }
            committed = try JSONDecoder().decode(Checkpoint.self, from: data)
            try TrustWire.nonce(committed.id)
            if manager.fileExists(atPath: directory.appendingPathComponent("publication").path) {
                usable = false
                return
            }
            guard (0...maxBytes).contains(committed.offset) else { throw TransferFailure(409, "recovery-required") }
            let file = try FileHandle(forUpdating: payload)
            defer { try? file.close() }
            let offset = UInt64(committed.offset)
            let length = try file.seekToEnd()
            guard length >= offset else { throw TransferFailure(409, "recovery-required") }
            if length != offset {
                try file.truncate(atOffset: offset)
                try file.synchronize()
            }
            try file.seek(toOffset: 0)
            var remaining = committed.offset
            while remaining > 0 {
                guard let bytes = try file.read(upToCount: Int(min(remaining, 64 * 1024))), !bytes.isEmpty else {
                    throw TransferFailure(409, "recovery-required")
                }
                digest.update(data: bytes)
                remaining -= Int64(bytes.count)
            }
            guard prefixDigest() == committed.prefixDigest else { throw TransferFailure(409, "recovery-required") }
        } else {
            try Data().write(to: payload, options: .withoutOverwriting)
            committed = Checkpoint(id: try TrustWire.random(), offset: 0, prefixDigest: TrustWire.hash(Data()))
            try persist(committed)
            try syncDirectory(directory.deletingLastPathComponent())
        }
    }

    func status() throws -> Checkpoint {
        lock.lock()
        defer { lock.unlock() }
        guard usable else { throw TransferFailure(409, "recovery-required") }
        return committed
    }

    func append(id: String, offset: Int64, length: Int, chunkDigest: String,
                read: () throws -> Data, validate: () throws -> Void) throws -> Checkpoint {
        lock.lock()
        defer { lock.unlock() }
        guard usable else { throw TransferFailure(409, "recovery-required") }
        guard id == committed.id, offset == committed.offset else { throw TransferFailure(409, "checkpoint-conflict") }
        guard (1...1_048_576).contains(length), Int64(length) <= maxBytes - offset else {
            throw TransferFailure(413, "stream-limit")
        }
        try validate()
        let bytes = try read()
        guard bytes.count == length, TrustWire.hash(bytes) == chunkDigest else {
            throw TransferFailure(422, "digest-mismatch")
        }
        try validate()

        // An uncertain write or journal replacement requires reopening from disk.
        usable = false
        let file = try FileHandle(forUpdating: payload)
        defer { try? file.close() }
        guard try file.seekToEnd() == UInt64(offset) else { throw TransferFailure(409, "recovery-required") }
        try file.write(contentsOf: bytes)
        try file.synchronize()
        do {
            try validate()
        } catch {
            try file.truncate(atOffset: UInt64(offset))
            try file.synchronize()
            usable = true
            throw error
        }
        digest.update(data: bytes)
        let next = Checkpoint(id: try TrustWire.random(), offset: offset + Int64(length), prefixDigest: prefixDigest())
        try persist(next)
        committed = next
        usable = true
        return next
    }

    struct Grant {
        let senderKey: Data
        let sessionId: String
        let transferId: String
        let manifestHash: String
        let fileId: String
        let grantId: String
    }

    private func readReceipt(grant: Grant, sourceTag: String, receiver: MacSigningIdentity) throws -> Data? {
        let publication = directory.appendingPathComponent("publication")
        let manager = FileManager.default
        if manager.fileExists(atPath: publication.path) {
            let file = try FileHandle(forReadingFrom: publication)
            defer { try? file.close() }
            guard let receipt = try file.read(upToCount: 4096), !receipt.isEmpty, receipt.count < 4096 else {
                throw TransferFailure(409, "recovery-required")
            }
            let saved = try StreamingControl.receipt.open(receipt, key: receiver.publicKey)
            guard saved["digest"] as? String == committed.prefixDigest, try TransferManifest.integer(saved["size"]) == committed.offset,
                  saved["fileId"] as? String == grant.fileId, saved["sourceTag"] as? String == sourceTag,
                  saved["transferId"] as? String == grant.transferId, saved["manifestHash"] as? String == grant.manifestHash,
                  saved["senderId"] as? String == MacSigningIdentity.deviceId(for: grant.senderKey),
                  saved["receiverId"] as? String == receiver.deviceId else {
                throw TransferFailure(409, "finish-binding")
            }
            return receipt
        }
        return nil
    }

    func savedReceipt(grant: Grant, sourceTag: String, receiver: MacSigningIdentity) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return try readReceipt(grant: grant, sourceTag: sourceTag, receiver: receiver)
    }

    func statusSigned(_ proof: Data, grant: Grant, sourceTag: String, receiver: MacSigningIdentity) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        var fields = try StreamingControl.statusRequest.open(proof, key: grant.senderKey)
        guard fields["sessionId"] as? String == grant.sessionId, fields["transferId"] as? String == grant.transferId,
              fields["manifestHash"] as? String == grant.manifestHash, fields["fileId"] as? String == grant.fileId else {
            throw TransferFailure(409, "status-binding")
        }
        let saved = try readReceipt(grant: grant, sourceTag: sourceTag, receiver: receiver) != nil
        guard saved || usable else { throw TransferFailure(409, "recovery-required") }
        fields["state"] = saved ? "saved" : (committed.offset == 0 ? "empty" : "staged")
        fields["checkpointId"] = committed.id
        fields["offset"] = committed.offset
        fields["prefixDigest"] = committed.prefixDigest
        return try TrustWire.envelope("stream-status", payload: TrustWire.canonical(fields), signer: receiver)
    }

    func appendSigned(_ proof: Data, contentLength: Int, grant: Grant, receiver: MacSigningIdentity,
                      read: () throws -> Data, validate: () throws -> Void) throws -> Data {
        let fields = try StreamingControl.chunks.open(proof, key: grant.senderKey)
        guard fields["sessionId"] as? String == grant.sessionId, fields["transferId"] as? String == grant.transferId,
              fields["manifestHash"] as? String == grant.manifestHash, fields["fileId"] as? String == grant.fileId,
              fields["grantId"] as? String == grant.grantId,
              try TransferManifest.integer(fields["length"]) == Int64(contentLength),
              let checkpointID = fields["checkpointId"] as? String, let chunkDigest = fields["chunkDigest"] as? String else {
            throw TransferFailure(409, "chunk-binding")
        }
        let checkpoint = try append(id: checkpointID, offset: TransferManifest.integer(fields["offset"]),
                                    length: contentLength, chunkDigest: chunkDigest, read: read, validate: validate)
        let payload = try TrustWire.canonical([
            "sessionId": grant.sessionId, "transferId": grant.transferId, "manifestHash": grant.manifestHash,
            "fileId": grant.fileId, "checkpointId": checkpoint.id, "offset": checkpoint.offset,
            "prefixDigest": checkpoint.prefixDigest, "requestHash": TrustWire.hash(TrustWire.canonical(fields)),
        ])
        return try TrustWire.envelope("stream-chunk", payload: payload, signer: receiver)
    }

    /// The transport authenticates the original peer and resolves the immutable file before calling.
    /// A durable intent blocks publication retries when the destination outcome is uncertain.
    func finishSigned(_ proof: Data, grant: Grant, sourceTag: String, declaredSize: Int64?,
                      receiver: MacSigningIdentity, validate: () throws -> Void,
                      publish: (URL, Int64, String) throws -> Void) throws -> (Int, Data) {
        lock.lock()
        defer { lock.unlock() }
        let fields = try StreamingControl.finish.open(proof, key: grant.senderKey)
        guard fields["sessionId"] as? String == grant.sessionId, fields["transferId"] as? String == grant.transferId,
              fields["manifestHash"] as? String == grant.manifestHash, fields["fileId"] as? String == grant.fileId,
              fields["sourceTag"] as? String == sourceTag, let digest = fields["digest"] as? String else {
            throw TransferFailure(409, "finish-binding")
        }
        let size = try TransferManifest.integer(fields["size"])
        let publication = directory.appendingPathComponent("publication")
        let manager = FileManager.default
        if let receipt = try readReceipt(grant: grant, sourceTag: sourceTag, receiver: receiver) {
            guard digest == committed.prefixDigest, size == committed.offset else { throw TransferFailure(409, "finish-binding") }
            return (200, receipt)
        }
        guard usable else { throw TransferFailure(409, "recovery-required") }
        guard fields["grantId"] as? String == grant.grantId, fields["checkpointId"] as? String == committed.id else {
            throw TransferFailure(409, "checkpoint-conflict")
        }
        try validate()
        if size != committed.offset || declaredSize.map({ $0 != size }) == true || digest != committed.prefixDigest {
            try persist(Data(), to: directory.appendingPathComponent("invalid"))
            usable = false
            try manager.removeItem(at: payload)
            if size != committed.offset || declaredSize.map({ $0 != size }) == true {
                throw TransferFailure(409, "length-mismatch")
            }
            throw TransferFailure(422, "digest-mismatch")
        }
        let receiptPayload = try TrustWire.canonical([
            "sessionId": grant.sessionId, "transferId": grant.transferId, "manifestHash": grant.manifestHash,
            "fileId": grant.fileId, "sourceTag": sourceTag, "digest": digest, "size": size,
            "senderId": MacSigningIdentity.deviceId(for: grant.senderKey), "receiverId": receiver.deviceId,
            "mode": StreamingOffer.mode, "status": "saved",
        ])
        let receipt = try TrustWire.envelope("stream-receipt", payload: receiptPayload, signer: receiver)
        usable = false
        try persist(Data(), to: publication)
        try validate()
        try publish(payload, size, digest)
        try persist(receipt, to: publication)
        try? manager.removeItem(at: payload)
        return (201, receipt)
    }

    private func prefixDigest() -> String {
        digest.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private func persist(_ checkpoint: Checkpoint) throws {
        try persist(JSONEncoder().encode(checkpoint), to: journal)
    }

    private func persist(_ data: Data, to path: URL) throws {
        try data.write(to: path, options: .atomic)
        let file = try FileHandle(forWritingTo: path)
        defer { try? file.close() }
        try file.synchronize()
        try syncDirectory(directory)
    }

    private func syncDirectory(_ url: URL) throws {
        let descriptor = open(url.path, O_RDONLY)
        guard descriptor >= 0 else { throw TransferFailure(507, "recovery-write-failed") }
        defer { close(descriptor) }
        guard fsync(descriptor) == 0 else { throw TransferFailure(507, "recovery-write-failed") }
    }
}

/// Canonical control fields for streaming. Transfer state checks are separate from wire validation.
enum StreamingControl {
    case approved, decision, chunks, chunk, statusRequest, statusReply, finish, receipt, receiptsRequest, receiptsReply

    private var schema: (operation: String, ids: [String], hashes: [String], values: [String]) {
        switch self {
        case .approved: ("stream-approved", ["grantId"], [], ["chunkMax", "expiresIn", "mode"])
        case .decision: ("stream-decision", [], [], ["decision", "mode"])
        case .chunks: ("stream-chunks", ["fileId", "checkpointId", "grantId"], ["chunkDigest"], ["length", "offset"])
        case .chunk: ("stream-chunk", ["fileId", "checkpointId"], ["prefixDigest", "requestHash"], ["offset"])
        case .statusRequest: ("stream-status", ["fileId", "requestId"], [], [])
        case .statusReply: ("stream-status", ["fileId", "requestId", "checkpointId"], ["prefixDigest"], ["offset", "state"])
        case .finish: ("stream-finish", ["fileId", "checkpointId", "grantId", "sourceTag"], ["digest"], ["size"])
        case .receipt: ("stream-receipt", ["fileId", "sourceTag"], ["digest", "receiverId", "senderId"], ["size", "mode", "status"])
        case .receiptsRequest: ("stream-receipts", [], [], ["startIndex"])
        case .receiptsReply: ("stream-receipts", [], [], ["startIndex", "nextIndex", "receipts"])
        }
    }

    func open(_ body: Data, key: Data) throws -> [String: Any] {
        let schema = self.schema
        let ids = ["sessionId", "transferId"] + schema.ids
        let hashes = ["manifestHash"] + schema.hashes
        let payload = try TrustWire.open(body, operation: schema.operation, key: key)
        let fields = try TrustWire.parse(payload, keys: Set(ids + hashes + schema.values))
        let invalid = TrustWire.Failure.invalidMessage
        func text(_ field: String) throws -> String {
            guard let value = fields[field] as? String else { throw invalid }
            return value
        }
        for field in ids { try TrustWire.nonce(text(field)) }
        for field in hashes {
            guard try TransferManifest.isHash(text(field)) else { throw invalid }
        }
        for field in schema.values {
            switch field {
            case "mode":
                guard try text(field) == StreamingOffer.mode else { throw invalid }
            case "chunkMax":
                guard try TransferManifest.integer(fields[field]) == 1_048_576 else { throw invalid }
            case "expiresIn":
                guard try (1...900).contains(TransferManifest.integer(fields[field])) else { throw invalid }
            case "decision":
                guard try ["declined", "expired"].contains(text(field)) else { throw invalid }
            case "length":
                guard try (1...1_048_576).contains(TransferManifest.integer(fields[field])) else { throw invalid }
            case "offset", "size":
                guard try TransferManifest.integer(fields[field]) <= StreamingOffer.maxFileBytes else { throw invalid }
            case "state":
                guard try ["empty", "staged", "saved"].contains(text(field)) else { throw invalid }
            case "status":
                guard try text(field) == "saved" else { throw invalid }
            case "startIndex", "nextIndex":
                guard try TransferManifest.integer(fields[field]) <= 10_000 else { throw invalid }
            case "receipts":
                guard let entries = fields[field] as? [[String: Any]], entries.count <= 100 else { throw invalid }
                for entry in entries {
                    _ = try Self.receipt.open(TrustWire.canonical(entry), key: key)
                }
            default:
                throw invalid
            }
        }
        return fields
    }
}

/// One approved slot. The caller owns the immutable source and durable final metadata.
struct StreamSender {
    let sender: MacSigningIdentity
    let receiverKey: Data
    let grant: StagedStream.Grant
    let file: StreamingOffer.File

    func send(source: FileHandle, persistFinal: (Int64, String) throws -> Void,
              post: (String, Data, Data?) async throws -> Data) async throws -> Data {
        let invalid = TrustWire.Failure.invalidMessage
        guard sender.publicKey == grant.senderKey, file.fileId == grant.fileId else { throw invalid }
        let base = ["sessionId": grant.sessionId, "transferId": grant.transferId,
                    "manifestHash": grant.manifestHash, "fileId": file.fileId]
        func exchange(_ op: String, _ extra: [String: Any], _ bytes: Data? = nil) async throws -> Data {
            var fields: [String: Any] = base
            fields.merge(extra) { _, value in value }
            let proof = try TrustWire.envelope(op, payload: TrustWire.canonical(fields), signer: sender)
            return try await post(op, proof, bytes)
        }
        func open(_ kind: StreamingControl, _ data: Data) throws -> [String: Any] {
            let reply = try kind.open(data, key: receiverKey)
            guard base.allSatisfy({ reply[$0.key] as? String == $0.value }) else { throw invalid }
            return reply
        }
        let nonce = try TrustWire.random()
        let status = try open(.statusReply, await exchange("stream-status", ["requestId": nonce]))
        var offset = try TransferManifest.integer(status["offset"])
        guard status["requestId"] as? String == nonce, status["state"] as? String == (offset == 0 ? "empty" : "staged"),
              offset <= file.maxSize, var checkpoint = status["checkpointId"] as? String else { throw invalid }
        var hash = SHA256()
        func prefix() -> String { hash.finalize().map { String(format: "%02x", $0) }.joined() }
        try source.seek(toOffset: 0)
        var remaining = offset
        while remaining > 0 {
            guard let bytes = try source.read(upToCount: Int(min(remaining, 1_048_576))), !bytes.isEmpty else { throw invalid }
            hash.update(data: bytes)
            remaining -= Int64(bytes.count)
        }
        guard prefix() == status["prefixDigest"] as? String else { throw invalid }
        while let bytes = try source.read(upToCount: 1_048_576), !bytes.isEmpty {
            try Task.checkCancellation()
            guard offset + Int64(bytes.count) <= file.maxSize else { throw TransferFailure(413, "stream-limit") }
            hash.update(data: bytes)
            var fields: [String: Any] = base
            fields["grantId"] = grant.grantId
            fields["checkpointId"] = checkpoint
            fields["offset"] = offset
            fields["length"] = bytes.count
            fields["chunkDigest"] = TrustWire.hash(bytes)
            let ack = try open(.chunk, await exchange("stream-chunks", fields, bytes))
            offset += Int64(bytes.count)
            guard try TransferManifest.integer(ack["offset"]) == offset, ack["prefixDigest"] as? String == prefix(),
                  ack["requestHash"] as? String == TrustWire.hash(try TrustWire.canonical(fields)),
                  let next = ack["checkpointId"] as? String, next != checkpoint else { throw invalid }
            checkpoint = next
        }
        guard file.size == nil || offset == file.size else { throw TransferFailure(409, "length-mismatch") }
        let digest = prefix()
        try Task.checkCancellation()
        try persistFinal(offset, digest)
        let receipt = try await exchange("stream-finish", ["size": offset, "digest": digest, "sourceTag": file.sourceTag,
                                                          "checkpointId": checkpoint, "grantId": grant.grantId])
        let saved = try open(.receipt, receipt)
        guard try TransferManifest.integer(saved["size"]) == offset, saved["digest"] as? String == digest,
              saved["sourceTag"] as? String == file.sourceTag, saved["senderId"] as? String == sender.deviceId,
              saved["receiverId"] as? String == MacSigningIdentity.deviceId(for: receiverKey) else { throw invalid }
        return receipt
    }
}
