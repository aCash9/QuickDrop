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
    var total: Int64 { files.reduce(0) { $0 + $1.size } }
    static func integer(_ value: Any?) throws -> Int64 {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
              String(cString: n.objCType) != "d", n.int64Value >= 0, n.int64Value <= 9_007_199_254_740_991 else {
            throw TrustWire.Failure.invalidMessage
        }
        return n.int64Value
    }
    init(_ raw: Any?, hash: String) throws {
        guard let array = raw as? [[String: Any]], (1...10_000).contains(array.count) else { throw TransferFailure(413, "manifest-limit") }
        var parsed: [File] = []
        var ids = Set<String>()
        var total: Int64 = 0
        for item in array {
            guard Set(item.keys) == ["digest", "fileId", "name", "size"],
                  let digest = item["digest"] as? String, Self.isHash(digest),
                  let id = item["fileId"] as? String, let name = item["name"] as? String else { throw TrustWire.Failure.invalidMessage }
            try TrustWire.nonce(id)
            let bytes = try TrustWire.decode(name)
            guard (1...255).contains(bytes.count), let basename = String(data: bytes, encoding: .utf8),
                  basename != ".", basename != "..", !basename.contains("/"), !basename.contains("\\"),
                  basename.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }),
                  ids.insert(id).inserted else { throw TrustWire.Failure.invalidMessage }
            let size = try Self.integer(item["size"])
            guard size <= 1_073_741_824, total <= 10_737_418_240 - size else { throw TransferFailure(413, "manifest-limit") }
            total += size
            parsed.append(File(digest: digest, fileId: id, name: name, size: size))
        }
        let encoded = try JSONSerialization.data(withJSONObject: array, options: [.sortedKeys, .withoutEscapingSlashes])
        guard Self.isHash(hash), TrustWire.hash(encoded) == hash else { throw TrustWire.Failure.invalidMessage }
        self.files = parsed
        self.hash = hash
    }
    static func validateSource(_ url: URL, against file: File) throws {
        let actual = try prepare([url]).files[0]
        guard actual.digest == file.digest, actual.size == file.size, actual.name == file.name else {
            throw TransferFailure(409, "source-changed")
        }
    }
    static func isHash(_ value: String) -> Bool { value.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil }
    static func selectionFailure(_ sizes: [Int?]) -> TransferFailure? {
        guard sizes.count <= 10_000 else { return TransferFailure(413, "count-limit") }
        var total: Int64 = 0
        for case let size? in sizes {
            guard size <= 1_073_741_824 else { return TransferFailure(413, "file-limit") }
            total += Int64(max(0, size))
            guard total <= 10_737_418_240 else { return TransferFailure(413, "batch-limit") }
        }
        return nil
    }

    static func fileSize(_ url: URL) -> Int? {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        return try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize
    }

    static func prepare(_ urls: [URL]) throws -> TransferManifest {
        try Task.checkCancellation()
        guard urls.count <= 10_000 else { throw TransferFailure(413, "count-limit") }
        let sizes = try urls.map { url in
            try Task.checkCancellation()
            return fileSize(url)
        }
        if let failure = selectionFailure(sizes) { throw failure }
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
                guard size <= 1_073_741_824 else { throw TransferFailure(413, "file-limit") }
                hash.update(data: data)
            }
            files.append(["digest": hash.finalize().map { String(format: "%02x", $0) }.joined(),
                          "fileId": try TrustWire.random(), "name": TrustWire.encode(Data(url.lastPathComponent.utf8)), "size": size])
        }
        let bytes = try JSONSerialization.data(withJSONObject: files, options: [.sortedKeys, .withoutEscapingSlashes])
        return try TransferManifest(files, hash: TrustWire.hash(bytes))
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
    }
    var onProgress: (@Sendable (Progress?) -> Void)?
    private var activeWrite: (grantId: String, key: String)?
    func stopReceiving(_ id: String) {
        stateLock.withLock {
            guard let activeWrite, activeWrite.grantId == id else { return }
            cancelled.insert(activeWrite.key)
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
    func begin(_ body: Data) throws -> Offer {
        lock.lock(); defer { lock.unlock() }
        let (session, fields) = try session(body, operation: "offers")
        if trust.session(session.id) != nil { _ = stateLock.withLock { revokedPeers.remove(session.peerId) } }
        try check(session)
        guard Set(fields.keys) == ["files", "manifestHash", "sessionId", "transferId"],
              let transfer = fields["transferId"] as? String, let hash = fields["manifestHash"] as? String else { throw TrustWire.Failure.invalidMessage }
        try TrustWire.nonce(transfer)
        let manifest = try TransferManifest(fields["files"], hash: hash)
        let key = session.peerId + "." + transfer
        if let grant = grants[session.peerId], let record = records[session.peerId + "." + grant.transferId], record.receipts.count == record.files.count {
            grants.removeValue(forKey: session.peerId)
        }
        guard stateLock.withLock({ offers[session.peerId] == nil }), grants[session.peerId].map({ grant in grant.deadline <= clock() || stateLock.withLock { cancelled.contains(session.peerId + "." + grant.transferId) } }) ?? true else { throw TransferFailure(409, "offer-conflict") }
        // Any surviving grant passed the expired/cancelled check above. Remove it before
        // fresh consent clears cancellation, so the old token can never become usable again.
        grants.removeValue(forKey: session.peerId)
        try retained(key)
        if let record = records[key] {
            guard record.manifestHash == hash, record.receiverId == identity.deviceId else { throw TransferFailure(409, "manifest-conflict") }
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
        let decision = clock() >= offer.deadline ? "expired" : decision
        guard decision == "accepted" else {
            fields["decision"] = decision == "expired" ? "expired" : "declined"
            return (403, try sign("offers", fields))
        }
        try cleanInterruptedStaging()
        try check(offer.session)
        guard clock() < offer.deadline else { throw TransferFailure(403, "offer-expired") }
        _ = try space(offer.consent.remainingBytes)
        if records[offer.key] == nil {
            guard records.count < 10_000, records.values.filter({ $0.senderId == offer.session.peerId }).count < 1000 else { throw TransferFailure(429, "recovery-capacity") }
            records[offer.key] = Record(senderId: offer.session.peerId, receiverId: identity.deviceId, receiverKey: identity.publicKey,
                                      senderKey: offer.session.peerKey, transferId: offer.transferId,
                                      manifestHash: offer.consent.manifest.hash, files: offer.consent.manifest.files, created: Date())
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
        return (201, try sign("offers", fields))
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
        guard var record = records[key], let file = record.files.first(where: { $0.fileId == fileId }), length == file.size else { throw TransferFailure(400, "invalid-file") }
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
            onProgress?(nil)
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
                if grants[session.peerId]?.transferId == transfer { grants.removeValue(forKey: session.peerId) }
                lock.unlock()
            }
            return try sign("cancel", fields)
        }
        lock.lock(); defer { lock.unlock() }
        try check(session)
        try retained(key)
        guard Set(fields.keys) == ["manifestHash", "sessionId", "startIndex", "transferId"], let record = records[key],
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
            self.grants = self.grants.filter { ids != nil && (!ids!.contains($0.key) || self.trust.session($0.value.session.id) != nil) }
        }
    }
    func sign(_ operation: String, _ fields: [String: Any]) throws -> Data {
        try TrustWire.envelope(operation, payload: TrustWire.canonical(fields), signer: identity)
    }
}
