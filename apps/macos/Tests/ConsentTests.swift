import CryptoKit
import Foundation
import Network

@main
struct ConsentTests {
    final class ProgressLog: @unchecked Sendable {
        private let lock = NSLock()
        private var events: [ManifestReceiver.Progress?] = []
        func add(_ value: ManifestReceiver.Progress?) { lock.withLock { events.append(value) } }
        var snapshot: [ManifestReceiver.Progress?] { lock.withLock { events } }
    }
    static var checks = 0
    static func check(_ value: Bool, _ message: String) {
        precondition(value, message); checks += 1
    }
    static func rejects(_ message: String, _ action: () throws -> Void) {
        do { try action(); fatalError(message) } catch { checks += 1 }
    }
    final class Rig {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("quickdrop-consent-\(UUID())")
        let suite = "quickdrop-consent-\(UUID())"
        let sender = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let receiver = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        var now: TimeInterval = 100
        var space: Int64? = 1_000_000_000
        var handshake: MacTrustHandshake!
        var engine: ManifestReceiver!
        var store: MacTrustStore!
        var sessionId = ""
        var defaults: UserDefaults!
        var recovery: URL { root.appendingPathComponent("state/records.json") }
        init() throws {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            defaults = UserDefaults(suiteName: suite)!
            store = MacTrustStore(defaults: defaults)
            handshake = MacTrustHandshake(identity: receiver, store: store, clock: { [unowned self] in now })
            try pair()
            engine = try newEngine()
        }
        deinit { defaults.removePersistentDomain(forName: suite); try? FileManager.default.removeItem(at: root) }
        func newEngine() throws -> ManifestReceiver {
            try ManifestReceiver(identity: receiver, trust: handshake, directory: root, recovery: recovery,
                capacity: { [unowned self] in space }, clock: { [unowned self] in now })
        }
        func pair() throws {
            let hello = try TrustWire.canonical(["senderKey": TrustWire.encode(sender.publicKey), "senderName": TrustWire.encode(Data("Phone".utf8)),
                                               "senderNonce": try TrustWire.random(), "senderVerification": "compare"])
            let reply = try handshake.hello(hello, tlsPin: String(repeating: "a", count: 64), receiverName: "Mac") { _, _, reply in reply(true) }
            let transcript = try TrustWire.open(reply, operation: "challenge", key: receiver.publicKey)
            sessionId = try TrustWire.parse(transcript, keys: TrustWire.transcriptKeys)["sessionId"] as! String
            _ = try handshake.authenticate(TrustWire.envelope("authenticate", payload: transcript, signer: sender))
        }
        func signed(_ op: String, _ fields: [String: Any]) throws -> Data {
            try TrustWire.envelope(op, payload: TrustWire.canonical(fields), signer: sender)
        }
        func offer(_ manifest: TransferManifest, transfer: String? = nil) throws -> ManifestReceiver.Offer {
            try engine.begin(signed("offers", ["files": manifest.files.map(\.object), "manifestHash": manifest.hash,
                                              "sessionId": sessionId, "transferId": try transfer ?? TrustWire.random()]))
        }
        func approve(_ offer: ManifestReceiver.Offer) throws -> String {
            let (status, body) = try engine.finish(offer, decision: "accepted")
            check(status == 201, "approved")
            let fields = try TrustWire.parse(TrustWire.open(body, operation: "offers", key: receiver.publicKey),
                keys: ["expiresIn", "grantId", "manifestHash", "sessionId", "transferId"])
            return fields["grantId"] as! String
        }
        func upload(_ offer: ManifestReceiver.Offer, grant: String, index: Int = 0, data: Data,
                    interrupt: (() throws -> Void)? = nil) throws -> (Int, Data, URL?) {
            let file = offer.consent.manifest.files[index]
            let proof = try signed("files", ["fileId": file.fileId, "grantId": grant, "manifestHash": offer.consent.manifest.hash,
                                             "sessionId": sessionId, "transferId": offer.transferId])
            var read = false
            return try engine.upload(proof, length: file.size) {
                if read { return nil }; read = true
                try interrupt?()
                return data.isEmpty ? nil : data
            }
        }
    }
    static func manifest(_ names: [String] = ["photo.jpg"], data: Data = Data("original".utf8)) throws -> TransferManifest {
        let files: [[String: Any]] = try names.map { ["fileId": try TrustWire.random(), "digest": TrustWire.hash(data),
                                                     "name": TrustWire.encode(Data($0.utf8)), "size": data.count] }
        return try parsed(files)
    }
    static func parsed(_ files: [[String: Any]]) throws -> TransferManifest {
        let bytes = try JSONSerialization.data(withJSONObject: files, options: [.sortedKeys, .withoutEscapingSlashes])
        return try TransferManifest(files, hash: TrustWire.hash(bytes))
    }
    #if QUICKDROP_LISTENER_TEST
    static func listenerRegression(_ identity: URL) async throws {
        let rig = try Rig()
        let listener = try UploadListener(identityFile: identity, password: "loopback", destination: rig.root)
        defer { listener.stop() }
        let handshake = MacTrustHandshake(identity: rig.receiver, store: rig.store)
        let engine = try ManifestReceiver(identity: rig.receiver, trust: handshake, directory: rig.root, recovery: rig.recovery)
        listener.presentManifest = { $0.decision.resolve("accepted") }
        let ready = DispatchSemaphore(value: 0)
        listener.start(state: { state in
            if case .ready = state { ready.signal() }
            if case let .failed(error) = state { fatalError("Listener failed: \(error)") }
        }, trust: handshake, manifests: engine, confirmPairing: { _, _, reply in reply(true) },
           approve: { _, _, _, reply in reply(false) }, saved: { _ in })
        precondition(ready.wait(timeout: .now() + 5) == .success)
        guard let port = listener.testPort else { fatalError("No loopback listener") }
        func connectProbe() -> Int32 {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = port.bigEndian
            address.sin_addr.s_addr = inet_addr("127.0.0.1")
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            precondition(result == 0, "Loopback connect failed on \(port), errno \(errno)")
            return fd
        }
        func expectCount(_ count: Int, seconds: Int = 3) async throws {
            for _ in 0..<(seconds * 100) {
                if listener.activeCount == count { return }
                try await Task.sleep(for: .milliseconds(10))
            }
            fatalError("Expected \(count) slots in use, got \(listener.activeCount)")
        }
        for _ in 0..<16 {
            let fd = connectProbe()
            try await expectCount(1)
            close(fd)
            try await expectCount(0)
        }
        let idle = connectProbe()
        defer { close(idle) }
        try await expectCount(1)
        try await expectCount(0, seconds: 19)
        let endpoint = URL(string: "https://127.0.0.1:\(port)")!
        let client = PhoneUpload(endpoint: endpoint, pin: listener.fingerprint)
        defer { client.close() }
        try await client.requireManifestSupport()
        try await expectCount(0)
        let suite = rig.suite + "-sender"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        _ = try await client.pair(identity: rig.sender, store: MacTrustStore(defaults: defaults), peerName: "Mac") { _, _ in true }
        let folder = rig.root.appendingPathComponent("source")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let file = folder.appendingPathComponent("probe.txt")
        let bytes = Data("QuickDrop loopback".utf8)
        try bytes.write(to: file)
        let manifest = try TransferManifest.prepare([file])
        let id = try TrustWire.random()
        let grant = try await client.offer(manifest: manifest, transferId: id, identity: rig.sender)
        let receipt = try await client.send(file: file, metadata: manifest.files[0], manifest: manifest,
            transferId: id, grantId: grant, identity: rig.sender)
        let saved = try await client.savedReceipts(manifest: manifest, transferId: id, start: 0, identity: rig.sender)
        check(saved[manifest.files[0].fileId] == receipt, "saved receipt survives failed discovery probes")
        check(try Data(contentsOf: rig.root.appendingPathComponent("probe.txt")) == bytes, "loopback payload matches")
        try await expectCount(0)
        if StreamingOffer.enabled {
            check(try await client.requireManifestSupport(), "stream capability advertised")
            let source = folder.appendingPathComponent("chunks.bin")
            let large = ProcessInfo.processInfo.environment["QUICKDROP_LARGE_TEST"] == "1"
            let size = large ? 1_073_741_867 : 1_048_619
            let tail = Data(repeating: 37, count: 43)
            try Data().write(to: source)
            let output = try FileHandle(forWritingTo: source)
            try output.seek(toOffset: UInt64(size - tail.count))
            try output.write(contentsOf: tail)
            try output.close()
            let stream = try TransferManifest(local: TransferManifest.prepare([source], localStream: true), tags: [TrustWire.random()])
            let transfer = try TrustWire.random()
            let token = try await client.offer(manifest: stream, transferId: transfer, identity: rig.sender)
            let log = ProgressLog()
            engine.onProgress = { log.add($0) }
            let result = try await client.send(file: source, metadata: stream.files[0], manifest: stream,
                                               transferId: transfer, grantId: token, identity: rig.sender)
            let updates = log.snapshot
            let active = updates.compactMap { $0 }
            check(active.first?.bytes == 1_048_576 && active.last?.bytes == Int64(size), "committed chunk progress")
            check(active.allSatisfy { $0.grantId == token && $0.name == "chunks.bin" && $0.total == size }, "progress belongs to approved file")
            check(updates.count == active.count + 1 && updates.last! == nil, "clear receiver progress after publication")
            let page = try await client.savedReceipts(manifest: stream, transferId: transfer, start: 0, identity: rig.sender)
            check(page[stream.files[0].fileId] == result, "stream receipt recovered over pinned HTTPS")
            let copy = try TransferManifest.prepare([rig.root.appendingPathComponent("chunks.bin")], localStream: true)
            check(copy.total == size && copy.files[0].digest == stream.files[0].digest, "stream bytes match")
            print("Streaming loopback passed with \(size) bytes and signed receipt recovery")
            try await expectCount(0)
        }
        var sockets: [Int32] = []
        defer { sockets.forEach { close($0) } }
        for count in 1...8 {
            sockets.append(connectProbe())
            try await expectCount(count)
        }
        listener.stop()
        try await expectCount(0)
        print("Listener cleanup passed: 16 pre-TLS disconnects, idle timeout, pinned HTTPS and stop at capacity")
    }
    #endif

    static func main() async throws {
        #if QUICKDROP_LISTENER_TEST
        if #available(macOS 15, *), CommandLine.arguments.count > 2 {
            try await listenerRegression(URL(fileURLWithPath: CommandLine.arguments[2]))
        }
        #endif
        if let address = ProcessInfo.processInfo.environment["QUICKDROP_TEST_ENDPOINT"],
           let pin = ProcessInfo.processInfo.environment["QUICKDROP_TEST_PIN"],
           let endpoint = URL(string: address) {
            let wrong = PhoneUpload(endpoint: endpoint, pin: String(repeating: "0", count: 64))
            defer { wrong.close() }
            do {
                try await wrong.requireManifestSupport()
                fatalError("Incorrect TLS pin accepted")
            } catch { print("Incorrect TLS pin rejected") }
            let correct = PhoneUpload(endpoint: endpoint, pin: pin)
            defer { correct.close() }
            try await correct.requireManifestSupport()
            print("Matching TLS pin accepted")
        }
        check(NearbyPhones.routeHosts(["169.254.1.2", "192.168.1.11", "192.168.1.11"], hostname: "phone.local.") ==
              ["192.168.1.11", "phone.local.", "169.254.1.2"], "prefer LAN and retain distinct fallbacks")
        check(NearbyPhones.routeHosts(["169.254.1.2"], hostname: "phone.local.") ==
              ["phone.local.", "169.254.1.2"], "try hostname before link-local")
        check(UploadListener.discoveryFields(fingerprint: "pin", supportsV2: true) ==
              ["id": "pin", "versions": "1,2"], "advertise both versions when ready")
        check(UploadListener.discoveryFields(fingerprint: "pin", supportsV2: false) ==
              ["id": "pin"], "omit v2 when unavailable")
        let fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))) as! [String: Any]
        for vector in fixture["vectors"] as! [[String: Any]] where vector["operation"] as? String == "offers" {
            let payload = vector["payload"] as! [String: Any]
            if let files = payload["files"], let hash = payload["manifestHash"] as? String {
                let manifest = try TransferManifest(files, hash: hash)
                check(!manifest.files.isEmpty, "shared manifest fixture")
            }
        }
        do {
            let rig = try Rig()
            let transfer = try TrustWire.random()
            let stream = try TransferManifest(local: manifest(), tags: [TrustWire.random()])
            let file = stream.files[0]
            func request(_ op: String, _ extra: [String: Any]) throws -> Data {
                var fields: [String: Any] = ["sessionId": rig.sessionId, "transferId": transfer, "manifestHash": stream.hash]
                fields.merge(extra) { _, new in new }
                return try rig.signed(op, fields)
            }
            func approveStream() throws -> String {
                let proof = try request("stream-offers", ["mode": StreamingOffer.mode, "files": stream.streamFiles])
                let offer = try rig.engine.begin(proof, streaming: true)
                let result = try rig.engine.finish(offer, decision: "accepted")
                return try StreamingControl.approved.open(result.1, key: rig.receiver.publicKey)["grantId"] as! String
            }
            func status() throws -> [String: Any] {
                let proof = try request("stream-status", ["requestId": TrustWire.random(), "fileId": file.fileId])
                let reply = try rig.engine.stream(proof, operation: "stream-status")
                return try StreamingControl.statusReply.open(reply.1, key: rig.receiver.publicKey)
            }
            let token = try approveStream()
            let initial = try status()
            let bytes = Data("orig".utf8)
            let proof = try request("stream-chunks", ["grantId": token, "offset": 0, "fileId": file.fileId,
                "checkpointId": initial["checkpointId"]!, "chunkDigest": TrustWire.hash(bytes), "length": bytes.count])
            _ = try rig.engine.stream(proof, operation: "stream-chunks", length: bytes.count) { bytes }
            try rig.pair()
            check(try approveStream() != token, "fresh streaming approval")
            check(try TransferManifest.integer(status()["offset"]) == 4, "retry retains staged prefix")
            rejects("old streaming grant") {
                _ = try rig.engine.stream(proof, operation: "stream-chunks", length: bytes.count) { fatalError("read stale request") }
            }
            let cancel = try rig.signed("cancel", ["sessionId": rig.sessionId, "transferId": transfer])
            _ = try rig.engine.control(cancel, operation: "cancel")
            let freshToken = try approveStream()
            let reset = try status()
            check(try TransferManifest.integer(reset["offset"]) == 0, "cancel deletes staged prefix")
            check(reset["checkpointId"] as? String != initial["checkpointId"] as? String, "cancel rotates checkpoint")
            let freshChunk = try request("stream-chunks", ["grantId": freshToken, "offset": 0, "fileId": file.fileId,
                "checkpointId": reset["checkpointId"]!, "chunkDigest": TrustWire.hash(bytes), "length": bytes.count])
            _ = try rig.engine.stream(freshChunk, operation: "stream-chunks", length: bytes.count) { bytes }
            let cancellations = ProgressLog()
            rig.engine.onSenderCancelled = { _ in cancellations.add(nil) }
            for _ in 0..<2 { _ = try rig.engine.control(cancel, operation: "cancel") }
            check(cancellations.snapshot.count == 1, "remote cancellation shown once for active stream")
        }
        let decision = ConsentDecision()
        let waiter = Task { await decision.value() }
        DispatchQueue.concurrentPerform(iterations: 100) { i in decision.resolve(i % 2 == 0 ? "accepted" : "declined") }
        let first = await waiter.value
        decision.resolve("expired")
        check(await decision.value() == first, "exactly one concurrent decision")
        let expired = ConsentDecision(); expired.resolve("expired"); expired.resolve("accepted")
        check(await expired.value() == "expired", "late acceptance cannot revive expiry")
        for name in ["..", ".", "a/b", "a\\b", "bad\nname", String(repeating: "x", count: 256)] {
            rejects("unsafe basename") { _ = try manifest([name]) }
        }
        let valid = try manifest()
        var files = valid.files.map(\.object)
        files.append(files[0]); rejects("duplicate IDs") { _ = try parsed(files) }
        files = valid.files.map(\.object); files[0]["size"] = true
        rejects("boolean size") { _ = try parsed(files) }
        let full = Array<Int?>(repeating: 1_073_741_824, count: 10)
        precondition(TransferManifest.selectionFailure(full) == nil)
        precondition(TransferManifest.selectionFailure(full + [1])?.code == "batch-limit")
        precondition(TransferManifest.selectionFailure([1_073_741_825])?.code == "file-limit")
        precondition(TransferManifest.selectionFailure(Array(repeating: 0, count: 10_001)) != nil)
        files[0]["size"] = 1_073_741_825; rejects("file limit") { _ = try parsed(files) }
        rejects("wrong manifest hash") { _ = try TransferManifest(valid.files.map(\.object), hash: String(repeating: "0", count: 64)) }
        do {
            let r = try Rig()
            r.space = 0
            rejects("preflight low storage") { _ = try r.offer(valid) }
            r.space = nil
            let unknown = try r.offer(valid)
            check(unknown.consent.storageUnknown, "unknown capacity disclosed")
            let declined = try r.engine.finish(unknown, decision: "declined")
            check(declined.0 == 403, "decline")
            rejects("duplicate decision") { _ = try r.engine.finish(unknown, decision: "accepted") }
            r.space = 1_000_000_000
            let timeout = try r.offer(valid)
            r.now += 61
            check(try r.engine.finish(timeout, decision: "accepted").0 == 403, "timeout wins late accept")
            let offer = try r.offer(valid)
            rejects("one pending per peer") { _ = try r.offer(valid) }
            let grant = try r.approve(offer)
            rejects("one live grant per peer") { _ = try r.offer(valid) }
            let output = try r.upload(offer, grant: grant, data: Data("original".utf8))
            check(try Data(contentsOf: output.2!) == Data("original".utf8), "published matching bytes")
            try PhoneUpload.validateReceipt(output.1, metadata: valid.files[0], manifestHash: valid.hash, transferId: offer.transferId,
                sessionId: r.sessionId, receiverKey: r.receiver.publicKey, senderId: r.sender.deviceId)
            checks += 1
            rejects("wrong receipt binding") {
                try PhoneUpload.validateReceipt(output.1, metadata: valid.files[0], manifestHash: valid.hash, transferId: try TrustWire.random(),
                    sessionId: r.sessionId, receiverKey: r.receiver.publicKey, senderId: r.sender.deviceId)
            }
            let repeatOutput = try r.upload(offer, grant: grant, data: Data("ignored".utf8))
            check(repeatOutput.0 == 200 && repeatOutput.1 == output.1 && repeatOutput.2 == nil, "completed ID never republishes")
            let rebuilt = try r.newEngine()
            let query = try r.signed("receipts", ["manifestHash": valid.hash, "sessionId": r.sessionId, "startIndex": 0, "transferId": offer.transferId])
            let page = try TrustWire.parse(TrustWire.open(rebuilt.control(query, operation: "receipts"), operation: "receipts", key: r.receiver.publicKey),
                keys: ["manifestHash", "nextIndex", "receipts", "sessionId", "startIndex", "transferId"])
            check((page["receipts"] as? [Any])?.count == 1 && page["nextIndex"] as? Int == 1, "durable receipt query after reload")
        }
        for failure in ["digest", "short", "long", "space", "pause", "forget", "read"] {
            let r = try Rig()
            let offer = try r.offer(valid); let grant = try r.approve(offer)
            rejects("write failure \(failure)") {
                let data = failure == "digest" ? Data("modified".utf8) : failure == "short" ? Data("x".utf8) : failure == "long" ? Data(repeating: 1, count: 20) : Data("original".utf8)
                _ = try r.upload(offer, grant: grant, data: data) {
                    switch failure {
                    case "space": r.space = 0
                    case "pause": r.handshake.stop()
                    case "forget": r.store.forget([r.sender.deviceId])
                    case "read": throw TransferFailure(400, "test-interruption")
                    default: break
                    }
                }
            }
            let names = try FileManager.default.contentsOfDirectory(atPath: r.root.path)
            check(!names.contains("photo.jpg") && !names.contains(where: { $0.hasPrefix(".quickdrop-") }), "no partial publication or staging")
            if ["digest", "short", "long", "space", "read"].contains(failure) {
                r.space = 1_000_000_000
                check(try r.upload(offer, grant: grant, data: Data("original".utf8)).0 == 201, "failed file remains retryable")
            }
        }
        do {
            let r = try Rig()
            let batch = try manifest(["same.txt", "same.txt"])
            let offer = try r.offer(batch); let grant = try r.approve(offer)
            let a = try r.upload(offer, grant: grant, data: Data("original".utf8))
            let b = try r.upload(offer, grant: grant, index: 1, data: Data("original".utf8))
            check(a.2!.lastPathComponent == "same.txt" && b.2!.lastPathComponent == "same (2).txt", "duplicate basenames allocate safely")
            check(try Data(contentsOf: a.2!) == Data(contentsOf: b.2!), "previous save preserved")
        }
        do {
            let r = try Rig(); let pending = try r.offer(valid)
            r.handshake.stop(); r.engine.revoke()
            check(await pending.consent.decision.value() == "declined", "pause resolves pending offer")
            rejects("pause prevents grant") { _ = try r.engine.finish(pending, decision: "accepted") }
        }
        do {
            let r = try Rig()
            let pending = try r.offer(valid)
            pending.consent.decision.resolve("accepted")
            let cancel = try r.signed("cancel", ["sessionId": r.sessionId, "transferId": pending.transferId])
            let acknowledgement = try r.engine.control(cancel, operation: "cancel")
            check(try TrustWire.open(acknowledgement, operation: "cancel", key: r.receiver.publicKey) ==
                TrustWire.canonical(["sessionId": r.sessionId, "transferId": pending.transferId]), "cancel acknowledged before queued approval")
            rejects("cancel prevents queued accepted decision from granting") { _ = try r.engine.finish(pending, decision: "accepted") }
            let fresh = try r.offer(valid, transfer: pending.transferId)
            check(fresh.consent.id != pending.consent.id && !fresh.consent.decision.resolved, "same-transfer retry requires fresh consent")
            rejects("stale finish cannot consume a new pending approval") { _ = try r.engine.finish(pending, decision: "accepted") }
            let grant = try r.approve(fresh)
            let saved = try r.upload(fresh, grant: grant, data: Data("original".utf8))
            check(saved.0 == 201 && saved.2 != nil, "fresh consent can save after pending cancellation")
        }
        do {
            let r = try Rig()
            let offer = try r.offer(valid)
            let grant = try r.approve(offer)
            rejects("receiver stop prevents publication") {
                _ = try r.upload(offer, grant: grant, data: Data("original".utf8)) {
                    r.engine.stopReceiving(grant)
                }
            }
            let next = try r.offer(valid)
            let nextGrant = try r.approve(next)
            let saved = try r.upload(next, grant: nextGrant, data: Data("original".utf8)) {
                r.engine.stopReceiving(grant)
            }
            check(saved.0 == 201 && saved.2 != nil, "stale receiver stop cannot cancel a new grant")
        }
        do {
            let r = try Rig(); let pending = try r.offer(valid)
            _ = try r.engine.control(r.signed("cancel", ["sessionId": r.sessionId, "transferId": pending.transferId]), operation: "cancel")
            check(await pending.consent.decision.value() == "declined", "cancel resolves unanswered pending consent")
            rejects("cancelled unanswered offer cannot grant") { _ = try r.engine.finish(pending, decision: "accepted") }
            let fresh = try r.offer(valid)
            _ = try r.approve(fresh)
        }
        do {
            let r = try Rig()
            var cancelDuringSpaceCheck = false
            var cancellation = Data()
            r.engine = try ManifestReceiver(identity: r.receiver, trust: r.handshake, directory: r.root,
                recovery: r.recovery, capacity: {
                    if cancelDuringSpaceCheck {
                        let done = DispatchSemaphore(value: 0)
                        DispatchQueue.global().async(execute: DispatchWorkItem {
                            // finish holds the receiver lock; cancellation must still revoke the offer.
                            _ = try! r.engine.control(cancellation, operation: "cancel")
                            done.signal()
                        })
                        precondition(done.wait(timeout: .now() + 2) == .success, "cancel blocked on approval processing")
                    }
                    return r.space
                }, clock: { r.now })
            let pending = try r.offer(valid)
            pending.consent.decision.resolve("accepted")
            cancellation = try r.signed("cancel", ["sessionId": r.sessionId, "transferId": pending.transferId])
            cancelDuringSpaceCheck = true
            rejects("concurrent cancellation during finish prevents grant commit") { _ = try r.engine.finish(pending, decision: "accepted") }
            cancelDuringSpaceCheck = false
            let fresh = try r.offer(valid, transfer: pending.transferId)
            let grant = try r.approve(fresh)
            check(try r.upload(fresh, grant: grant, data: Data("original".utf8)).0 == 201, "fresh consent succeeds after concurrent cancellation")
        }
        do {
            let r = try Rig(); let offer = try r.offer(valid); let grant = try r.approve(offer)
            let cancellation = try r.signed("cancel", ["sessionId": r.sessionId, "transferId": offer.transferId])
            rejects("contended cancellation interrupts staging") {
                _ = try r.upload(offer, grant: grant, data: Data("original".utf8)) {
                    let done = DispatchSemaphore(value: 0)
                    DispatchQueue.global().async(execute: DispatchWorkItem {
                        _ = try! r.engine.control(cancellation, operation: "cancel")
                        done.signal()
                    })
                    precondition(done.wait(timeout: .now() + 2) == .success, "cancel blocked on staging")
                }
            }
            let fresh = try r.offer(valid, transfer: offer.transferId)
            rejects("fresh pending consent never revives cancelled grant") { _ = try r.upload(offer, grant: grant, data: Data("original".utf8)) }
            let newGrant = try r.approve(fresh)
            check(try r.upload(fresh, grant: newGrant, data: Data("original".utf8)).0 == 201, "new grant works after contended staging cancellation")
        }
        do {
            let r = try Rig(); let offer = try r.offer(valid); let grant = try r.approve(offer)
            rejects("cancel during staging") {
                _ = try r.upload(offer, grant: grant, data: Data("original".utf8)) {
                    let cancel = try r.signed("cancel", ["sessionId": r.sessionId, "transferId": offer.transferId])
                    _ = try r.engine.control(cancel, operation: "cancel")
                }
            }
            let fresh = try r.offer(valid, transfer: offer.transferId)
            let newGrant = try r.approve(fresh)
            _ = try r.upload(fresh, grant: newGrant, data: Data("original".utf8))
            let subsequent = try r.offer(valid)
            check(try r.engine.finish(subsequent, decision: "declined").0 == 403, "completed grant does not block next offer")
        }
        do {
            let r = try Rig(); let offer = try r.offer(valid); let grant = try r.approve(offer)
            _ = try r.upload(offer, grant: grant, data: Data("original".utf8)) {
                rejects("concurrent duplicate write") { _ = try r.upload(offer, grant: grant, data: Data("original".utf8)) }
            }
            r.engine = try r.newEngine()
            rejects("restart invalidates grants") { _ = try r.upload(offer, grant: grant, data: Data("original".utf8)) }
        }
        do {
            let r = try Rig(); let empty = try manifest(["empty"], data: Data())
            let offer = try r.offer(empty); let grant = try r.approve(offer)
            let saved = try r.upload(offer, grant: grant, data: Data())
            check(try Data(contentsOf: saved.2!).isEmpty, "zero byte manifest file")
        }
        do {
            let r = try Rig(); let batch = try manifest((0..<201).map { "file\($0)" })
            let offer = try r.offer(batch); let grant = try r.approve(offer)
            _ = try r.upload(offer, grant: grant, index: 100, data: Data("original".utf8))
            for (start, end, count) in [(0, 100, 0), (100, 200, 1), (200, 201, 0), (201, 201, 0)] {
                let query = try r.signed("receipts", ["manifestHash": batch.hash, "sessionId": r.sessionId, "startIndex": start, "transferId": offer.transferId])
                let fields = try TrustWire.parse(TrustWire.open(r.engine.control(query, operation: "receipts"), operation: "receipts", key: r.receiver.publicKey),
                    keys: ["manifestHash", "nextIndex", "receipts", "sessionId", "startIndex", "transferId"])
                check(fields["nextIndex"] as? Int == end && (fields["receipts"] as? [Any])?.count == count, "bounded sparse receipt page")
            }
            rejects("invalid page index") {
                _ = try r.engine.control(r.signed("receipts", ["manifestHash": batch.hash, "sessionId": r.sessionId, "startIndex": 202, "transferId": offer.transferId]), operation: "receipts")
            }
        }
        do {
            let r = try Rig(); let offer = try r.offer(valid); _ = try r.approve(offer)
            var records = try JSONDecoder().decode([String: ManifestReceiver.Record].self, from: Data(contentsOf: r.recovery))
            let key = records.keys.first!
            records[key]!.journal[valid.files[0].fileId] = r.root.appendingPathComponent("photo.jpg").path
            try JSONEncoder().encode(records).write(to: r.recovery)
            let staging = r.root.appendingPathComponent(".quickdrop-\(UUID())")
            try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: false)
            r.engine = try r.newEngine()
            check(FileManager.default.fileExists(atPath: staging.path), "startup leaves Downloads alone")
            _ = try r.approve(r.offer(valid))
            check(!FileManager.default.fileExists(atPath: staging.path), "first approval cleans interrupted staging")
            rejects("uncertain journal cannot republish") { _ = try r.offer(valid, transfer: offer.transferId) }
            let old = records[key]!
            records[key] = ManifestReceiver.Record(senderId: old.senderId, receiverId: old.receiverId, receiverKey: old.receiverKey, senderKey: old.senderKey, transferId: old.transferId,
                manifestHash: old.manifestHash, files: old.files, created: Date(timeIntervalSinceNow: -604801))
            try JSONEncoder().encode(records).write(to: r.recovery)
            r.engine = try r.newEngine()
            rejects("expired transfer cannot become fresh") { _ = try r.offer(valid, transfer: offer.transferId) }
            let tombstones = try JSONDecoder().decode([String: ManifestReceiver.Record].self, from: Data(contentsOf: r.recovery))
            check(tombstones[key]!.expired, "durable expired transfer tombstone")
        }
        do {
            let r = try Rig()
            let fields: [String: Any] = ["files": valid.files.map(\.object), "manifestHash": valid.hash,
                                         "sessionId": r.sessionId, "transferId": try TrustWire.random()]
            let payload = try TrustWire.canonical(fields)
            let noncanonical = Data(" ".utf8) + payload
            rejects("signed noncanonical payload rejected") {
                _ = try r.engine.begin(TrustWire.envelope("offers", payload: noncanonical, signer: r.sender))
            }
            let impostor = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
            rejects("wrong signing identity rejected") {
                _ = try r.engine.begin(TrustWire.envelope("offers", payload: payload, signer: impostor))
            }
        }
        let uiRig = try Rig()
        let panel = await MainActor.run { ReceivePanel(trustStore: uiRig.store) }
        let uiOffer = try uiRig.offer(valid)
        let second = IncomingConsent(id: try TrustWire.random(), sender: "Other", deviceId: try TrustWire.random(),
            manifest: valid, remainingBytes: valid.total, savedCount: 0, storageUnknown: false, decision: ConsentDecision())
        await MainActor.run {
            var notifications: [String] = []
            panel.notifyRequest = { id, _ in notifications.append(id) }
            panel.present(uiOffer.consent); panel.present(second); panel.present(second)
            check(panel.incoming.count == 2 && notifications.count == 2, "closed panel retains requests and notifies once")
            panel.focusRequest(second.id)
            check(panel.incoming.first?.id == second.id, "notification entry targets its pending request")
            panel.focusRequest("stale-notification")
            check(!second.decision.resolved, "notification never decides an offer")
            second.decision.resolve("expired")
        }
        // Removal is deliberately scheduled onto the main actor by the production callback.
        try await Task.sleep(for: .milliseconds(20))
        await MainActor.run {
            check(panel.incoming.count == 1, "expired request removed from panel")
            panel.present(second)
            check(panel.incoming.count == 1, "late notification cannot revive expired request")
            uiOffer.consent.decision.resolve("declined")
        }
        print("Mac consent regression: \(checks) checks passed")
    }
}
