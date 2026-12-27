import CryptoKit
import Foundation

/// Exercises production wire requests without listening on a port or using real identities.
final class LifecycleProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (Int, Data))!
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        do {
            let (status, data) = try Self.handler(request)
            let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: ["Content-Length": String(data.count)])!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
    static func body(_ request: URLRequest) -> Data {
        if let data = request.httpBody { return data }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open(); defer { stream.close() }
        var result = Data(); var buffer = [UInt8](repeating: 0, count: 65536)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count <= 0 { break }
            result.append(contentsOf: buffer.prefix(count))
        }
        return result
    }
}

@main
struct LifecycleTests {
    // The engine serializes its network workers internally. Only this immutable test handle crosses queues.
    final class ConcurrentReceiver: @unchecked Sendable {
        let engine: ManifestReceiver
        init(_ engine: ManifestReceiver) { self.engine = engine }
    }
    // This command-line harness has no UI event loop; short waits coordinate two synchronous workers.
    static func wait(_ semaphore: DispatchSemaphore, seconds: Double) -> DispatchTimeoutResult {
        semaphore.wait(timeout: .now() + seconds)
    }
    static var checks = 0
    static func check(_ value: Bool, _ message: String) { precondition(value, message); checks += 1 }
    static func rejects(_ message: String, _ action: () throws -> Void) {
        do { try action(); fatalError(message) } catch { checks += 1 }
    }
    @MainActor
    static func streamingOfferFixture() throws {
        let fixtureURL = URL(fileURLWithPath: CommandLine.arguments[1])
            .deletingLastPathComponent().appendingPathComponent("streaming-v2-vectors.json")
        let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as! [String: Any]
        let keys = fixture["keys"] as! [String: [String: String]]
        let key = try TrustWire.decode(keys["sender"]!["publicKey"]!)
        let vectors = fixture["vectors"] as! [[String: Any]]
        let vector = vectors.first { $0["operation"] as? String == "stream-offers" }!
        let controls: [StreamingControl] = [.approved, .decision, .chunks, .chunk, .statusRequest,
                                            .statusReply, .finish, .receipt, .receiptsRequest, .receiptsReply]
        assert(vectors.count == controls.count + 1)
        for (control, fixture) in zip(controls, vectors.dropFirst()) {
            let signer = fixture["signer"] as! String
            let signingKey = try TrustWire.decode(keys[signer]!["publicKey"]!)
            let wrongKey = try TrustWire.decode(keys[signer == "sender" ? "receiver" : "sender"]!["publicKey"]!)
            let body = try TrustWire.canonical(fixture["envelope"] as! [String: String])
            let actual = try control.open(body, key: signingKey)
            let expected = try TrustWire.canonical(fixture["payload"] as! [String: Any])
            let actualBytes = try TrustWire.canonical(actual)
            assert(actualBytes == expected)
            assert((try? control.open(body, key: wrongKey)) == nil)
        }
        var envelope = vector["envelope"] as! [String: String]
        let offer = try StreamingOffer(body: TrustWire.canonical(envelope), senderKey: key)
        assert(offer.manifestHash == fixture["manifestHash"] as? String)
        assert(offer.files.count == 1 && offer.files[0].name == "abc.txt")
        assert(offer.files[0].size == nil && offer.files[0].maxSize == 16)
        envelope["payload"] = TrustWire.encode(Data("{}".utf8))
        let changed = try TrustWire.canonical(envelope)
        assert((try? StreamingOffer(body: changed, senderKey: key)) == nil)
    }

    static func stagedStreamRecovery() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let stage = try StagedStream(directory: directory, maxBytes: 6)
        let empty = try stage.status()
        let bytes = Data("abc".utf8)
        let committed = try stage.append(id: empty.id, offset: 0, length: 3,
                                         chunkDigest: TrustWire.hash(bytes), read: { bytes }, validate: {})
        assert(committed.offset == 3 && committed.id != empty.id)
        assert(committed.prefixDigest == TrustWire.hash(bytes))
        let stale = try? stage.append(id: empty.id, offset: 0, length: 3,
                                      chunkDigest: TrustWire.hash(bytes), read: { fatalError("read stale chunk") }, validate: {})
        assert(stale == nil)
        let payload = directory.appendingPathComponent("payload")
        let file = try FileHandle(forWritingTo: payload)
        try file.seekToEnd()
        try file.write(contentsOf: Data("tail".utf8))
        try file.close()
        let recovered = try StagedStream(directory: directory, maxBytes: 6)
        let status = try recovered.status()
        assert(status == committed)
        var validations = 0
        let rejected = try? recovered.append(id: status.id, offset: status.offset, length: 3,
                                             chunkDigest: TrustWire.hash(bytes), read: { bytes }, validate: {
            validations += 1
            if validations == 3 { throw TransferFailure(403, "expired") }
        })
        assert(rejected == nil && validations == 3)
        let rolledBack = try Data(contentsOf: payload)
        assert(rolledBack == bytes)
        let sender = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let receiver = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let grant = try StagedStream.Grant(senderKey: sender.publicKey, sessionId: TrustWire.random(),
                                           transferId: TrustWire.random(), manifestHash: TrustWire.hash(bytes),
                                           fileId: TrustWire.random(), grantId: TrustWire.random())
        let proofPayload = try TrustWire.canonical([
            "sessionId": grant.sessionId, "transferId": grant.transferId, "manifestHash": grant.manifestHash,
            "fileId": grant.fileId, "grantId": grant.grantId, "checkpointId": status.id,
            "offset": status.offset, "chunkDigest": TrustWire.hash(bytes), "length": 3,
        ])
        let proof = try TrustWire.envelope("stream-chunks", payload: proofPayload, signer: sender)
        assert((try? recovered.appendSigned(proof, contentLength: 2, grant: grant, receiver: receiver,
                                            read: { fatalError("read mismatched framing") }, validate: {})) == nil)
        let ack = try recovered.appendSigned(proof, contentLength: 3, grant: grant, receiver: receiver,
                                             read: { bytes }, validate: {})
        let fields = try StreamingControl.chunk.open(ack, key: receiver.publicKey)
        assert(fields["offset"] as? Int64 == 6 && fields["prefixDigest"] as? String == TrustWire.hash(bytes + bytes))
        assert(fields["requestHash"] as? String == TrustWire.hash(proofPayload))
        try Data("corrupt".utf8).write(to: payload)
        assert((try? StagedStream(directory: directory, maxBytes: 6)) == nil)
    }

    static func stagedPublicationRecovery() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let stage = try StagedStream(directory: directory, maxBytes: 0)
        let downloads = directory.appendingPathComponent("downloads")
        try FileManager.default.createDirectory(at: downloads, withIntermediateDirectories: false)
        let original = downloads.appendingPathComponent("empty.bin")
        try Data("original".utf8).write(to: original)
        let checkpoint = try stage.status()
        let sender = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let receiver = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let grant = try StagedStream.Grant(senderKey: sender.publicKey, sessionId: TrustWire.random(),
                                           transferId: TrustWire.random(), manifestHash: TrustWire.hash(Data()),
                                           fileId: TrustWire.random(), grantId: TrustWire.random())
        let sourceTag = try TrustWire.random()
        let fields = ["sessionId": grant.sessionId, "transferId": grant.transferId, "manifestHash": grant.manifestHash,
                      "fileId": grant.fileId, "grantId": grant.grantId, "checkpointId": checkpoint.id,
                      "size": 0, "digest": checkpoint.prefixDigest, "sourceTag": sourceTag] as [String: Any]
        let proof = try TrustWire.envelope("stream-finish", payload: TrustWire.canonical(fields), signer: sender)
        var publications = 0
        let saved = try stage.finishSigned(proof, grant: grant, sourceTag: sourceTag, declaredSize: 0,
                                          receiver: receiver, validate: {}) { url, size, digest in
            let bytes = try Data(contentsOf: url)
            assert(size == 0 && bytes.isEmpty && digest == TrustWire.hash(bytes))
            let output = try ReceivedFileStore(directory: downloads).publishVerified(url, named: "empty.bin", validate: {})
            assert(output.lastPathComponent == "empty (2).bin")
            publications += 1
        }
        let reopened = try StagedStream(directory: directory, maxBytes: 0)
        let recovered = try reopened.finishSigned(proof, grant: grant, sourceTag: sourceTag, declaredSize: 0,
                                                 receiver: receiver, validate: { fatalError("old grant reused") }) { _, _, _ in
            fatalError("published twice")
        }
        assert(saved.0 == 201 && recovered.0 == 200 && saved.1 == recovered.1 && publications == 1)
        let files = try FileManager.default.contentsOfDirectory(atPath: downloads.path)
        assert(Set(files) == ["empty.bin", "empty (2).bin"])
    }

    static func resumeStream() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let data = Data(repeating: 7, count: 1_048_579)
        let size = Int64(data.count)
        let sender = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let receiver = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let grant = try StagedStream.Grant(senderKey: sender.publicKey, sessionId: TrustWire.random(),
                                           transferId: TrustWire.random(), manifestHash: TrustWire.hash(data),
                                           fileId: TrustWire.random(), grantId: TrustWire.random())
        let file = try StreamingOffer.File(fileId: grant.fileId, sourceTag: TrustWire.random(), name: "test", size: size, maxSize: size)
        let client = StreamSender(sender: sender, receiverKey: receiver.publicKey, grant: grant, file: file)
        var stage = try StagedStream(directory: directory, maxBytes: size)
        var sent = [Int]()
        var finalSaved = false
        func attempt(_ source: Data) async throws -> Data {
            let url = directory.appendingPathComponent("source")
            try source.write(to: url)
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            return try await client.send(source: handle, persistFinal: { length, hash in
                assert(length == size && hash == TrustWire.hash(data))
                finalSaved = true
            }) { op, proof, chunk in
                switch op {
                case "stream-status":
                    return try stage.statusSigned(proof, grant: grant, sourceTag: file.sourceTag, receiver: receiver)
                case "stream-chunks":
                    sent.append(chunk!.count)
                    let ack = try stage.appendSigned(proof, contentLength: chunk!.count, grant: grant, receiver: receiver,
                                                     read: { chunk! }, validate: {})
                    if sent.count == 1 { throw URLError(.networkConnectionLost) }
                    return ack
                case "stream-finish":
                    return try stage.finishSigned(proof, grant: grant, sourceTag: file.sourceTag, declaredSize: size,
                                                  receiver: receiver, validate: {}) { path, _, _ in
                        let saved = try Data(contentsOf: path)
                        assert(finalSaved && saved == data)
                    }.1
                default: fatalError(op)
                }
            }
        }
        do { _ = try await attempt(data); fatalError("expected lost reply") } catch URLError.networkConnectionLost {}
        stage = try StagedStream(directory: directory, maxBytes: size)
        var changed = data
        changed[0] = 1
        do { _ = try await attempt(changed); fatalError("accepted changed prefix") } catch TrustWire.Failure.invalidMessage {}
        assert(!finalSaved && sent == [1_048_576])
        let receipt = try await attempt(data)
        let restored = try StagedStream(directory: directory, maxBytes: size)
        let saved = try restored.savedReceipt(grant: grant, sourceTag: file.sourceTag, receiver: receiver)
        assert(sent == [1_048_576, 3] && saved == receipt)
    }

    static func main() async throws {
        try await resumeStream()
        try streamingOfferFixture()
        try stagedStreamRecovery()
        try stagedPublicationRecovery()
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("quickdrop-lifecycle-\(UUID())")
        let suite = "quickdrop-lifecycle-\(UUID())"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite); try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let urls = (0..<3).map { root.appendingPathComponent("source-\($0).txt") }
        let contents = [Data("first".utf8), Data(), Data("last".utf8)]
        for (url, data) in zip(urls, contents) { try data.write(to: url) }
        let sender = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let receiver = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let pin = String(repeating: "a", count: 64)
        let endpoint = URL(string: "https://lifecycle.test:18765")!
        let recovery = OutgoingRecovery(url: root.appendingPathComponent("sender/outgoing.json"))
        var batch = try OutgoingBatch.prepare(urls, senderId: sender.deviceId, destinationPin: pin, destinationName: "Phone")
        batch.receiverKey = receiver.publicKey
        try recovery.save(batch)
        let loaded = try recovery.load()!
        check(loaded.transferId == batch.transferId && loaded.files.map(\.fileId) == batch.files.map(\.fileId), "immutable IDs survive restart")
        check(try loaded.manifest.hash == batch.manifestHash, "immutable manifest survives restart")
        check(try loaded.source(at: 0).standardizedFileURL == urls[0].standardizedFileURL, "bookmark resolves after reload")
        let attrs = try FileManager.default.attributesOfItem(atPath: recovery.url.path)
        check((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600, "private recovery file")
        try loaded.checkRetention(now: loaded.created.addingTimeInterval(10))
        rejects("backward clock cannot revive transfer") { try loaded.checkRetention(now: loaded.created.addingTimeInterval(-1)) }
        rejects("expired transfer cannot acquire fresh ID") { try loaded.checkRetention(now: loaded.created.addingTimeInterval(7 * 86400)) }

        let destination = root.appendingPathComponent("received")
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        let receiverStore = MacTrustStore(defaults: defaults)
        let handshake = MacTrustHandshake(identity: receiver, store: receiverStore)
        var engine = try ManifestReceiver(identity: receiver, trust: handshake, directory: destination,
            recovery: root.appendingPathComponent("receiver/recovery.json"))
        let senderDefaults = UserDefaults(suiteName: suite + "-sender")!
        defer { senderDefaults.removePersistentDomain(forName: suite + "-sender") }
        let senderStore = MacTrustStore(defaults: senderDefaults)
        var uploaded = [String]()
        var lostReply = false
        LifecycleProtocol.handler = { request in
            let body = LifecycleProtocol.body(request)
            switch request.url!.path {
            case "/v2/capabilities": return (200, try TrustWire.canonical(["features": ["mutual-p256", "manifest", "receipts"], "versions": [2]]))
            case "/v2/hello":
                return (200, try handshake.hello(body, tlsPin: pin, receiverName: "Phone") { _, _, reply in reply(true) })
            case "/v2/authenticate": return (200, try handshake.authenticate(body))
            case "/v2/offers": return try engine.finish(engine.begin(body), decision: "accepted")
            case "/v2/receipts": return (200, try engine.control(body, operation: "receipts"))
            case "/v2/cancel": return (200, try engine.control(body, operation: "cancel"))
            case "/v2/files":
                let proof = try TrustWire.decode(request.value(forHTTPHeaderField: "QuickDrop-Proof")!)
                let fields = try TrustWire.parse(TrustWire.open(proof, operation: "files", key: sender.publicKey),
                    keys: ["fileId", "grantId", "manifestHash", "sessionId", "transferId"])
                uploaded.append(fields["fileId"] as! String)
                var read = false
                let (status, receipt, _) = try engine.upload(proof, length: Int64(body.count)) {
                    if read { return nil }; read = true
                    return body.isEmpty ? nil : body
                }
                if lostReply { lostReply = false; throw URLError(.networkConnectionLost) }
                return (status, receipt)
            default: throw URLError(.unsupportedURL)
            }
        }
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [LifecycleProtocol.self]
        // A v1-only receiver must fail the v2 preflight without an offer or upload.
        // This tests transport policy; the native explicit-legacy warning still needs a UI check.
        let v2Handler = LifecycleProtocol.handler
        var legacyRequests = [String]()
        LifecycleProtocol.handler = { request in
            legacyRequests.append(request.url!.path)
            return (404, Data())
        }
        let legacyProbe = PhoneUpload(endpoint: endpoint, pin: pin, configuration: config)
        do {
            try await legacyProbe.requireManifestSupport()
            fatalError("v1-only receiver passed v2 capability preflight")
        } catch { checks += 1 }
        legacyProbe.close()
        check(legacyRequests == ["/v2/capabilities"], "v2 cannot silently send through v1 endpoints")
        LifecycleProtocol.handler = v2Handler
        func connect() async throws -> PhoneUpload {
            let uploader = PhoneUpload(endpoint: endpoint, pin: pin, configuration: config)
            try await uploader.requireManifestSupport()
            _ = try await uploader.pair(identity: sender, store: senderStore, peerName: "Phone") { _, _ in true }
            return uploader
        }
        var uploader = try await connect()
        let manifest = try batch.manifest
        var grant = try await uploader.offer(manifest: manifest, transferId: batch.transferId, identity: sender)
        check(try await uploader.savedReceipts(manifest: manifest, transferId: batch.transferId, start: 0, identity: sender).isEmpty, "fresh batch has no invented receipts")
        let first = try await uploader.send(file: urls[0], metadata: batch.files[0], manifest: manifest,
            transferId: batch.transferId, grantId: grant, identity: sender)
        batch.receipts[batch.files[0].fileId] = first
        try recovery.save(batch)
        let fresh = try await connect()
        // A process restart can leave the old receiver grant alive. Fresh proof must revoke it.
        do {
            _ = try await fresh.offer(manifest: manifest, transferId: batch.transferId, identity: sender)
            fatalError("unfinished grant unexpectedly replaced")
        } catch { checks += 1 }
        try await fresh.cancel(transferId: batch.transferId, identity: sender)
        fresh.close()
        do {
            try await uploader.send(file: urls[1], metadata: batch.files[1], manifest: manifest,
                transferId: batch.transferId, grantId: grant, identity: sender)
            fatalError("cancel must revoke grant")
        } catch { checks += 1 }
        uploader.close()
        // Simulate both sender and receiver process restart. Grants are not persisted.
        engine = try ManifestReceiver(identity: receiver, trust: handshake, directory: destination,
            recovery: root.appendingPathComponent("receiver/recovery.json"))
        batch = try recovery.load()!
        uploader = try await connect()
        defer { uploader.close() }
        grant = try await uploader.offer(manifest: manifest, transferId: batch.transferId, identity: sender)
        let historic = try await uploader.savedReceipts(manifest: manifest, transferId: batch.transferId, start: 0, identity: sender)
        check(historic[batch.files[0].fileId] == first, "fresh session validates historical saved receipt")
        batch.receipts.merge(historic) { a, _ in a }
        uploaded.removeAll()
        for (index, file) in batch.files.enumerated() where batch.receipts[file.fileId] == nil {
            if index == 2 { lostReply = true }
            do {
                batch.receipts[file.fileId] = try await uploader.send(file: urls[index], metadata: file, manifest: manifest,
                    transferId: batch.transferId, grantId: grant, identity: sender)
            } catch {
                batch.receipts.merge(try await uploader.savedReceipts(manifest: manifest, transferId: batch.transferId, start: 0, identity: sender)) { a, _ in a }
            }
            try recovery.save(batch)
        }
        check(batch.complete && batch.receipts.count == 3, "partial retry completes with empty file and lost final reply")
        check(!uploaded.contains(batch.files[0].fileId), "partial retry skips completed file")
        let saved = try FileManager.default.contentsOfDirectory(at: destination, includingPropertiesForKeys: nil)
        check(saved.count == 3, "no duplicate saved files after retry")
        for i in 0..<3 { check(try Data(contentsOf: destination.appendingPathComponent(urls[i].lastPathComponent)) == contents[i], "matching saved bytes") }
        check(try recovery.load()!.complete, "all validated receipts survive restart")

        // Page validation must reject wrong bindings, duplicate/out-of-window entries and cursors.
        func page(_ overrides: [String: Any] = [:]) throws -> Data {
            var fields: [String: Any] = ["manifestHash": manifest.hash, "sessionId": uploader.authenticated!.sessionId,
                "startIndex": 0, "nextIndex": 3, "transferId": batch.transferId,
                "receipts": try [TrustWire.parse(first, keys: ["payload", "signature"])]]
            fields.merge(overrides) { _, new in new }
            return try TrustWire.envelope("receipts", payload: TrustWire.canonical(fields), signer: receiver)
        }
        func validate(_ data: Data, start: Int = 0) throws -> [String: Data] {
            try PhoneUpload.validatePage(data, manifest: manifest, transferId: batch.transferId, start: start,
                sessionId: uploader.authenticated!.sessionId, receiverKey: receiver.publicKey, senderId: sender.deviceId)
        }
        check(try validate(page()).count == 1, "sparse page accepted")
        for override: [String: Any] in [["nextIndex": 2], ["startIndex": 1], ["sessionId": try TrustWire.random()],
            ["transferId": try TrustWire.random()], ["manifestHash": String(repeating: "0", count: 64)]] {
            rejects("invalid page binding rejected") { _ = try validate(page(override)) }
        }
        let entry = try TrustWire.parse(first, keys: ["payload", "signature"])
        rejects("duplicate receipt rejected") { _ = try validate(page(["receipts": [entry, entry]])) }
        rejects("receipt from earlier window rejected") { _ = try validate(page(["startIndex": 1]), start: 1) }
        check(try validate(page(["startIndex": 3, "receipts": []]), start: 3).isEmpty, "terminal page accepted")
        let manyFiles: [[String: Any]] = try (0..<205).map { index in
            ["digest": TrustWire.hash(Data()), "fileId": try TrustWire.random(),
             "name": TrustWire.encode(Data("file-\(index)".utf8)), "size": 0]
        }
        let many = try TransferManifest(manyFiles, hash: TrustWire.hash(JSONSerialization.data(withJSONObject: manyFiles, options: [.sortedKeys, .withoutEscapingSlashes])))
        var seen = Set<String>()
        for start in stride(from: 0, to: 205, by: 100) {
            let index = start == 200 ? 204 : start
            let file = many.files[index]
            let receipt = try TrustWire.envelope("receipt", payload: TrustWire.canonical([
                "digest": file.digest, "fileId": file.fileId, "manifestHash": many.hash,
                "receiverId": receiver.deviceId, "senderId": sender.deviceId,
                "sessionId": try TrustWire.random(), "size": file.size, "status": "saved", "transferId": batch.transferId]), signer: receiver)
            let page = try TrustWire.envelope("receipts", payload: TrustWire.canonical([
                "manifestHash": many.hash, "nextIndex": min(start + 100, 205), "startIndex": start,
                "receipts": [try TrustWire.parse(receipt, keys: ["payload", "signature"])],
                "sessionId": uploader.authenticated!.sessionId, "transferId": batch.transferId]), signer: receiver)
            let result = try PhoneUpload.validatePage(page, manifest: many, transferId: batch.transferId, start: start,
                sessionId: uploader.authenticated!.sessionId, receiverKey: receiver.publicKey, senderId: sender.deviceId)
            seen.formUnion(result.keys)
        }
        check(seen.count == 3, "100-slot sparse pagination includes later windows")
        let wrong = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        rejects("wrong receipt signer rejected on restore") {
            var bad = batch; bad.receiverKey = wrong.publicKey; try recovery.save(bad); _ = try recovery.load()
        }
        try recovery.save(batch)
        let terminal = try recovery.load()!
        check(terminal.transferId == loaded.transferId, "retry never changes transfer ID")

        try TransferManifest.validateSource(urls[0], against: batch.files[0])
        try Data("changed".utf8).write(to: urls[0])
        rejects("changed source cannot reuse immutable file ID") { try TransferManifest.validateSource(urls[0], against: batch.files[0]) }
        try FileManager.default.removeItem(at: urls[0])
        rejects("lost file access fails before sending") { try TransferManifest.validateSource(urls[0], against: batch.files[0]) }
        try contents[0].write(to: urls[0])
        try TransferManifest.validateSource(urls[0], against: batch.files[0])
        checks += 1

        var meter = TransferMeter(total: 100, saved: 20, now: 10)
        meter.update(30, size: 80)
        check(meter.fraction == 0.5 && meter.speed(now: 12) == 15 && meter.eta(now: 12) == 50.0 / 15, "byte progress, speed, ETA")
        meter.update(10, size: 80)
        check(meter.current == 30, "out-of-order delegate updates cannot regress progress")
        meter.update(900, size: 80); meter.finish(size: 80)
        check(meter.fraction == 1 && meter.current == 0, "clamped bytes reset after receipt")
        check(TransferMeter(total: 0, saved: 0, now: 10).eta(now: 12) == nil, "zero-byte ETA remains unknown")
        var availability = AvailabilityRecovery(paused: false)
        check(availability.shouldRun, "enabled receiver can run")
        availability.sleeping = true; check(!availability.shouldRun, "sleep suspends receiver")
        availability.paused = true; availability.sleeping = false
        check(!availability.shouldRun, "wake preserves explicit pause")
        availability.online = false; availability.paused = false
        check(!availability.shouldRun, "network loss suspends")
        availability.online = true; check(availability.shouldRun, "network return recovers enabled receiving")
        availability.paused = true; availability.online = false; availability.online = true
        check(!availability.shouldRun, "network change never overrides pause")
        let panel = ReceivePanel(trustStore: senderStore, outgoingRecovery: recovery)
        let otherPin = String(repeating: "c", count: 64)
        var reverse = NearbyPhones.Phone(id: "Renamed", endpoint: endpoint, fingerprint: otherPin)
        reverse.proof = try handshake.routeProof(pin)
        panel.recognize([reverse])
        check(senderStore.key(forTLSPin: otherPin) == nil, "proof cannot move to a different certificate")
        reverse.proof = try handshake.routeProof(otherPin)
        panel.recognize([reverse])
        check(senderStore.key(forTLSPin: otherPin) == receiver.publicKey, "paired key recognizes new route")
        panel.restoreOutgoing()
        check(panel.outgoingBatch?.complete == true, "panel restores completed receipt state")
        var interrupted = batch; interrupted.receipts.removeValue(forKey: batch.files[2].fileId)
        try recovery.save(interrupted)
        panel.restoreOutgoing()
        let samePeer = NearbyPhones.Phone(id: "Renamed Phone", endpoint: endpoint, fingerprint: pin)
        check(panel.canRetry(on: samePeer), "retry matches verified key across rename")
        check(!panel.canRetry(on: NearbyPhones.Phone(id: "Phone", endpoint: endpoint, fingerprint: String(repeating: "b", count: 64))), "same display name cannot redirect recovery")
        check(panel.sendStatus.isEmpty, "recovery does not interrupt Mac launch")
        panel.sending = true
        panel.cancelOutgoing(userInitiated: true)
        panel.sending = false
        check(!panel.hasUnfinishedBatch && !panel.canRetry(on: samePeer), "explicit stop disables retry")
        let stoppedBatch = try recovery.load()
        check(stoppedBatch?.state == "cancelled" && stoppedBatch?.receipts == interrupted.receipts,
              "explicit stop retains saved receipts")
        panel.sendStatus = ""
        panel.restoreOutgoing()
        check(panel.outgoingBatch == nil && panel.sendStatus.isEmpty, "cancel stays dismissed after restart")
        let cancel = Task { try TransferManifest.prepare(urls) }
        cancel.cancel()
        do { _ = try await cancel.value; fatalError("cancelled preparation accepted") } catch { checks += 1 }
        let stopTransfer = try TrustWire.random()
        let stopGrant = try await uploader.offer(manifest: manifest, transferId: stopTransfer, identity: sender)
        let stopEngine = ConcurrentReceiver(engine)
        let reading = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
        let stopped = DispatchSemaphore(value: 0), writerDone = DispatchSemaphore(value: 0)
        let proof = try TrustWire.envelope("files", payload: TrustWire.canonical([
            "fileId": batch.files[0].fileId, "grantId": stopGrant, "manifestHash": manifest.hash,
            "sessionId": uploader.authenticated!.sessionId, "transferId": stopTransfer]), signer: sender)
        DispatchQueue.global().async {
            defer { writerDone.signal() }
            var read = false
            _ = try? stopEngine.engine.upload(proof, length: Int64(contents[0].count)) {
                if read { return nil }; read = true
                reading.signal(); release.wait()
                return contents[0]
            }
        }
        check(wait(reading, seconds: 2) == .success, "writer holds publication lock")
        stopEngine.engine.whenStopped { stopped.signal() }
        check(wait(stopped, seconds: 0.02) == .timedOut, "receiver restart waits for old writes")
        release.signal()
        check(wait(writerDone, seconds: 2) == .success && wait(stopped, seconds: 2) == .success,
              "stopped receiver becomes quiescent without blocking UI")
        let restarted = try ManifestReceiver(identity: receiver, trust: handshake, directory: destination,
            recovery: root.appendingPathComponent("receiver/recovery.json"))
        let query = try TrustWire.envelope("receipts", payload: TrustWire.canonical([
            "manifestHash": manifest.hash, "sessionId": uploader.authenticated!.sessionId,
            "startIndex": 0, "transferId": batch.transferId]), signer: sender)
        let preserved = try PhoneUpload.validatePage(restarted.control(query, operation: "receipts"), manifest: manifest,
            transferId: batch.transferId, start: 0, sessionId: uploader.authenticated!.sessionId,
            receiverKey: receiver.publicKey, senderId: sender.deviceId)
        check(preserved.count == 3, "receiver recovery retains earlier durable receipts after stopping a write")
        check(try FileManager.default.contentsOfDirectory(at: destination, includingPropertiesForKeys: nil).count == 3,
              "stopped write publishes no partial or duplicate file")
        try Data("broken".utf8).write(to: recovery.url)
        panel.restoreOutgoing()
        check(panel.recoveryError != nil, "corrupt recovery blocks new sends")
        // Reuse production authentication and request parsing for the clipboard client.
        try receiverStore.verify(publicKey: sender.publicKey, name: "Phone")
        try senderStore.verify(publicKey: receiver.publicKey, name: "Mac")
        senderStore.bind(receiver.publicKey, toTLSPin: pin)
        let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf:
            URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: [String: String]]
        let empty = fixture["empty"]!
        let text = fixture["text"]!
        let image = fixture["image"]!
        LifecycleProtocol.handler = { request in
            let body = LifecycleProtocol.body(request)
            switch request.url!.path {
            case "/v2/clipboard-hello":
                return (200, try handshake.hello(body, tlsPin: pin, receiverName: "Mac", knownOnly: true) { _, _, _ in
                    fatalError("Clipboard auth requested pairing")
                })
            case "/v2/authenticate":
                return (200, try handshake.authenticate(body))
            case "/v2/clipboard":
                let (session, payload) = try engine.session(body, operation: "clipboard")
                let fields = try TrustWire.parse(TrustWire.canonical(payload), keys: ["cursor", "data", "kind", "sequence", "sessionId"])
                switch fields["sequence"] as? String {
                case "1":
                    guard fields["cursor"] as? String == "", fields["kind"] as? String == "none" else { throw URLError(.badServerResponse) }
                    return (200, try handshake.withClipboardSession(session.id, sequence: 1) { try TrustWire.canonical(image) })
                case "2":
                    guard fields["cursor"] as? String == image["cursor"], fields["kind"] as? String == text["kind"],
                          fields["data"] as? String == text["data"] else { throw URLError(.badServerResponse) }
                    return (200, try handshake.withClipboardSession(session.id, sequence: 2) { try TrustWire.canonical(empty) })
                default: throw URLError(.badServerResponse)
                }
            default: throw URLError(.unsupportedURL)
            }
        }
        let clipboard = PhoneUpload(endpoint: endpoint, pin: pin, configuration: config)
        defer { clipboard.close() }
        _ = try await clipboard.pair(identity: sender, store: senderStore, peerName: "Mac", knownOnly: true) { _, _ in false }
        let (cursor, received) = try await clipboard.syncClipboard(identity: sender, cursor: "", sequence: 1, item: nil)
        check(received?.kind == "image" && received.map { TrustWire.encode($0.bytes) } == image["data"], "clipboard receives a PNG")
        let outgoing = try ClipboardItem.decode(kind: text["kind"]!, data: text["data"]!)
        let (_, echo) = try await clipboard.syncClipboard(identity: sender, cursor: cursor, sequence: 2, item: outgoing)
        check(echo == nil, "clipboard push can be acknowledged without an echo")
        rejects("invalid clipboard UTF-8") { _ = try ClipboardItem(kind: "text", bytes: Data([255])) }
        rejects("oversized clipboard text") { _ = try ClipboardItem(kind: "text", bytes: Data(repeating: 65, count: ClipboardItem.limit + 1)) }
        rejects("truncated clipboard image") { _ = try ClipboardItem(kind: "image", bytes: Data([137, 80, 78, 71])) }
        print("Mac lifecycle regression: \(checks) checks passed")
    }
}
