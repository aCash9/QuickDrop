import CryptoKit
import ImageIO
import Foundation
import Security

final class PhoneUpload: NSObject, URLSessionTaskDelegate {
    private let progressLock = NSLock()
    private var progressCallback: (@Sendable (Int64) -> Void)?
    var onProgress: (@Sendable (Int64) -> Void)? {
        get { progressLock.withLock { progressCallback } }
        set { progressLock.withLock { progressCallback = newValue } }
    }
    private let pin: String
    private(set) var authenticated: TrustWire.Challenge?
    private let endpoint: URL
    private let configuration: URLSessionConfiguration
    private lazy var session: URLSession = {
        let config = configuration
        config.timeoutIntervalForRequest = 70
        config.timeoutIntervalForResource = 900
        return URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }()

    init(endpoint: URL, pin: String, configuration: URLSessionConfiguration = .ephemeral) {
        self.endpoint = endpoint
        self.configuration = configuration
        self.pin = pin.lowercased()
    }

    func close() { session.invalidateAndCancel() }

    @MainActor
    func pair(identity: MacSigningIdentity, store: MacTrustStore, peerName: String, knownOnly: Bool = false,
              confirm: (String, String) async -> Bool) async throws -> String {
        var expectedKey = store.key(forTLSPin: pin)
        guard !knownOnly || expectedKey != nil else { throw TrustWire.Failure.revoked }
        var replacedIdentity = false
        let trustRevision = store.revision
        for attempt in 0..<2 {
            let verification = expectedKey == nil || attempt == 1 ? "compare" : "known"
            let nonce = try TrustWire.random()
            let senderName = String((Host.current().localizedName ?? "Mac").prefix(128))
            let hello = try TrustWire.canonical([
                "senderKey": TrustWire.encode(identity.publicKey),
                "senderName": TrustWire.encode(Data(senderName.utf8)),
                "senderNonce": nonce, "senderVerification": verification])
            let (challengeBody, challengeResponse) = try await trustRequest(knownOnly ? "clipboard-hello" : "hello", body: hello)
            guard challengeResponse.statusCode == 200 else { throw UploadError.rejected(challengeResponse.statusCode) }
            let challenge = try TrustWire.validateChallenge(challengeBody,
                senderKey: identity.publicKey, senderName: senderName, senderNonce: nonce,
                senderVerification: verification, tlsPin: pin)
            let receiverKey = challenge.receiverKey
            let receiverName = challenge.receiverName
            if let expected = expectedKey, expected != receiverKey {
                if knownOnly { throw TrustError.identityChanged }
                if attempt == 0 { expectedKey = nil; replacedIdentity = true; continue }
                throw TrustError.identityChanged
            }
            let needsComparison = TrustWire.comparisonRequired(challenge.fields)
            if needsComparison {
                if knownOnly { throw TrustWire.Failure.revoked }
                let title = replacedIdentity ? "\(receiverName) (identity changed)" : receiverName
                guard await confirm(title, TrustWire.comparisonCode(challenge.transcript)) else { throw TrustWire.Failure.revoked }
            } else if !store.contains(receiverKey) {
                throw UploadError.invalidResponse
            }
            guard store.revision == trustRevision else { throw TrustWire.Failure.revoked }
            let proof = try TrustWire.envelope("authenticate", payload: challenge.transcript, signer: identity)
            let (replyBody, replyResponse) = try await trustRequest("authenticate", body: proof)
            guard replyResponse.statusCode == 200 else { throw UploadError.rejected(replyResponse.statusCode) }
            try TrustWire.validateAuthenticated(replyBody, challenge: challenge)
            guard store.revision == trustRevision else { throw TrustWire.Failure.revoked }
            if !knownOnly {
                try store.verify(publicKey: receiverKey, name: receiverName)
                store.bind(receiverKey, toTLSPin: pin)
            }
            authenticated = challenge
            return receiverName
        }
        throw UploadError.invalidResponse
    }

    func trustRequest(_ operation: String, body: Data) async throws -> (Data, HTTPURLResponse) {
        guard endpoint.scheme == "https", endpoint.host != nil,
              pin.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw UploadError.invalidEndpoint
        }
        var request = URLRequest(url: endpoint.appendingPathComponent("v2").appendingPathComponent(operation))
        if operation == "nearby" { request.timeoutInterval = 2 }
        if operation == "clipboard" || operation == "clipboard-hello" { request.timeoutInterval = 5 }
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(String(body.count), forHTTPHeaderField: "Content-Length")
        let (data, response) = try await boundedData(for: request)
        guard data.count <= 4_194_304, let response = response as? HTTPURLResponse else {
            throw UploadError.invalidResponse
        }
        return (data, response)
    }

    func offer(count: Int, challenge: String? = nil) async throws -> String {
        var request = try request(path: "offers")
        request.httpBody = Data()
        request.setValue("0", forHTTPHeaderField: "Content-Length")
        let sender = String((Host.current().localizedName ?? "Mac").prefix(30))
        request.setValue(Self.encode(Data(sender.utf8)), forHTTPHeaderField: "QuickDrop-Sender")
        request.setValue(String(count), forHTTPHeaderField: "QuickDrop-Count")
        if let challenge { request.setValue(challenge, forHTTPHeaderField: "QuickDrop-Pairing") }
        let (_, response) = try await session.data(for: request)
        let approved = try check(response)
        guard let token = approved.value(forHTTPHeaderField: "QuickDrop-Token"),
              token.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil else {
            throw UploadError.invalidResponse
        }
        return token
    }

    func send(file: URL, token: String) async throws {
        let access = file.startAccessingSecurityScopedResource()
        defer { if access { file.stopAccessingSecurityScopedResource() } }
        let hashing = Task.detached(priority: .userInitiated) {
            let fileHandle = try FileHandle(forReadingFrom: file)
            defer { try? fileHandle.close() }
            var hash = SHA256()
            var size = 0
            while let chunk = try fileHandle.read(upToCount: 65536), !chunk.isEmpty {
                try Task.checkCancellation()
                size += chunk.count
                guard size <= 1_073_741_824 else { throw UploadError.tooLarge }
                hash.update(data: chunk)
            }
            return (size, Data(hash.finalize()))
        }
        let (size, digest) = try await withTaskCancellationHandler { try await hashing.value } onCancel: { hashing.cancel() }
        try Task.checkCancellation()
        var request = try request(path: "files")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue(String(size), forHTTPHeaderField: "Content-Length")
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        request.setValue(Self.encode(Data(file.lastPathComponent.utf8)), forHTTPHeaderField: "QuickDrop-Name")
        request.setValue(Self.encode(digest), forHTTPHeaderField: "QuickDrop-SHA256")
        let (_, response) = try await session.upload(for: request, fromFile: file)
        _ = try check(response)
    }

    private func request(path: String) throws -> URLRequest {
        guard endpoint.scheme == "https", endpoint.host != nil, endpoint.user == nil,
              pin.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw UploadError.invalidEndpoint
        }
        var request = URLRequest(url: endpoint.appendingPathComponent("v1").appendingPathComponent(path))
        request.httpMethod = "POST"
        return request
    }

    private func check(_ response: URLResponse) throws -> HTTPURLResponse {
        guard let response = response as? HTTPURLResponse else { throw UploadError.invalidResponse }
        guard response.statusCode == 201 else { throw UploadError.rejected(response.statusCode) }
        return response
    }

    private static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let actual = SHA256.hash(data: SecCertificateCopyData(leaf) as Data)
            .map { String(format: "%02x", $0) }.joined()
        guard pin == actual else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64,
                    totalBytesSent: Int64, totalBytesExpectedToSend: Int64) {
        if ["/v1/files", "/v2/files"].contains(task.originalRequest?.url?.path ?? "") { onProgress?(totalBytesSent) }
    }

    enum UploadError: LocalizedError {
        case invalidEndpoint, invalidResponse, tooLarge, unsupported, rejected(Int)
        var errorDescription: String? {
            switch self {
            case .invalidEndpoint: "Enter a valid Android address and fingerprint."
            case .invalidResponse: "The phone returned an invalid response."
            case .unsupported: "This device does not support verified file sharing yet."
            case .tooLarge: "Files must be 1 GiB or smaller."
            case .rejected(403): "The phone declined or did not answer."
            case .rejected(let status): "The phone rejected the transfer (HTTP \(status))."
            }
        }
    }
}

func pairingCode(_ fingerprint: String, _ challenge: String) -> String {
    let hex = SHA256.hash(data: Data((fingerprint + challenge).utf8)).prefix(6)
        .map { String(format: "%02X", $0) }
    return stride(from: 0, to: hex.count, by: 2)
        .map { hex[$0...$0 + 1].joined() }.joined(separator: " ")
}

extension PhoneUpload {
    private func boundedData(for request: URLRequest) async throws -> (Data, URLResponse) {
        let (bytes, response) = try await session.bytes(for: request, delegate: self)
        guard response.expectedContentLength <= 4_194_304 else { throw UploadError.invalidResponse }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 4_194_304 else { throw UploadError.invalidResponse }
            data.append(byte)
        }
        return (data, response)
    }
    @discardableResult
    func requireManifestSupport() async throws -> Bool {
        var request = URLRequest(url: endpoint.appendingPathComponent("v2/capabilities"))
        request.httpMethod = "GET"
        let (body, response) = try await boundedData(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw UploadError.unsupported }
        let fields = try TrustWire.parse(body, keys: ["features", "versions"])
        guard fields["versions"] as? [Int] == [2], let features = fields["features"] as? [String],
              Set(features).isSuperset(of: ["mutual-p256", "manifest", "receipts"]) else { throw UploadError.unsupported }
        return features.contains(StreamingOffer.mode)
    }
    func offer(manifest: TransferManifest, transferId: String, identity: MacSigningIdentity) async throws -> String {
        guard let authenticated else { throw TrustWire.Failure.revoked }
        var fields: [String: Any] = ["files": manifest.files.map(\.object), "manifestHash": manifest.hash,
                                     "sessionId": authenticated.sessionId, "transferId": transferId]
        if manifest.streaming {
            fields["files"] = manifest.streamFiles
            fields["mode"] = StreamingOffer.mode
        }
        let operation = manifest.streaming ? "stream-offers" : "offers"
        let envelope = try TrustWire.envelope(operation, payload: TrustWire.canonical(fields), signer: identity)
        guard envelope.count <= 4_194_304 else { throw TransferFailure(413, "manifest-limit") }
        let (body, response) = try await trustRequest(operation, body: envelope)
        if response.statusCode == 403 {
            let decision = try manifest.streaming ? StreamingControl.decision.open(body, key: authenticated.receiverKey) : TrustWire.parse(TrustWire.open(body, operation: "offers", key: authenticated.receiverKey),
                keys: ["decision", "manifestHash", "sessionId", "transferId"])
            guard decision["sessionId"] as? String == authenticated.sessionId,
                  decision["transferId"] as? String == transferId,
                  decision["manifestHash"] as? String == manifest.hash,
                  let reason = decision["decision"] as? String, ["declined", "expired"].contains(reason)
            else { throw UploadError.invalidResponse }
            throw TransferFailure(403, reason)
        }
        guard response.statusCode == 201 else { throw UploadError.rejected(response.statusCode) }
        let reply = try manifest.streaming ? StreamingControl.approved.open(body, key: authenticated.receiverKey) : TrustWire.parse(TrustWire.open(body, operation: "offers", key: authenticated.receiverKey),
            keys: ["expiresIn", "grantId", "manifestHash", "sessionId", "transferId"])
        guard reply["sessionId"] as? String == authenticated.sessionId, reply["transferId"] as? String == transferId,
              reply["manifestHash"] as? String == manifest.hash, let grant = reply["grantId"] as? String,
              (1...900).contains(try TransferManifest.integer(reply["expiresIn"])) else { throw UploadError.invalidResponse }
        try TrustWire.nonce(grant)
        return grant
    }
    @discardableResult
    func send(file: URL, metadata: TransferManifest.File, manifest: TransferManifest,
              transferId: String, grantId: String, identity: MacSigningIdentity) async throws -> Data {
        guard let authenticated else { throw TrustWire.Failure.revoked }
        if manifest.streaming {
            guard let index = manifest.files.firstIndex(where: { $0.fileId == metadata.fileId }) else { throw UploadError.invalidResponse }
            let slot = StagedStream.Grant(senderKey: identity.publicKey, sessionId: authenticated.sessionId,
                transferId: transferId, manifestHash: manifest.hash, fileId: metadata.fileId, grantId: grantId)
            let info = StreamingOffer.File(fileId: metadata.fileId, sourceTag: manifest.tags[index], name: metadata.basename,
                                          size: metadata.size, maxSize: metadata.size)
            let sender = StreamSender(sender: identity, receiverKey: authenticated.receiverKey, grant: slot, file: info)
            let handle = try FileHandle(forReadingFrom: file)
            defer { try? handle.close() }
            return try await sender.send(source: handle, persistFinal: { size, digest in
                // The outgoing journal already holds the expected size and digest.
                guard size == metadata.size, digest == metadata.digest else { throw TransferFailure(409, "source-changed") }
            }) { op, proof, chunk in
                let result: (Data, URLResponse)
                if let chunk {
                    var request = URLRequest(url: self.endpoint.appendingPathComponent("v2/stream-chunks"))
                    request.httpMethod = "POST"
                    request.httpBody = chunk
                    request.setValue(TrustWire.encode(proof), forHTTPHeaderField: "QuickDrop-Proof")
                    request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
                    request.setValue(String(chunk.count), forHTTPHeaderField: "Content-Length")
                    result = try await self.boundedData(for: request)
                } else {
                    result = try await self.trustRequest(op, body: proof)
                }
                guard let status = (result.1 as? HTTPURLResponse)?.statusCode,
                      status == 200 || (op == "stream-finish" && status == 201) else { throw UploadError.invalidResponse }
                if chunk != nil {
                    let ack = try StreamingControl.chunk.open(result.0, key: authenticated.receiverKey)
                    self.onProgress?(try TransferManifest.integer(ack["offset"]))
                }
                return result.0
            }
        }
        let payload = try TrustWire.canonical(["fileId": metadata.fileId, "grantId": grantId, "manifestHash": manifest.hash,
                                             "sessionId": authenticated.sessionId, "transferId": transferId])
        let proof = try TrustWire.envelope("files", payload: payload, signer: identity)
        var request = URLRequest(url: endpoint.appendingPathComponent("v2/files"))
        request.httpMethod = "POST"
        request.setValue(TrustWire.encode(proof), forHTTPHeaderField: "QuickDrop-Proof")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue(String(metadata.size), forHTTPHeaderField: "Content-Length")
        let access = file.startAccessingSecurityScopedResource()
        defer { if access { file.stopAccessingSecurityScopedResource() } }
        request.httpBodyStream = InputStream(url: file)
        let (body, response) = try await boundedData(for: request)
        guard let status = (response as? HTTPURLResponse)?.statusCode, [200, 201].contains(status) else { throw UploadError.invalidResponse }
        try Self.validateReceipt(body, metadata: metadata, manifestHash: manifest.hash, transferId: transferId,
                                 sessionId: authenticated.sessionId, receiverKey: authenticated.receiverKey, senderId: identity.deviceId)
        return body
    }
    static func validateReceipt(_ body: Data, metadata: TransferManifest.File, manifestHash: String,
                                transferId: String, sessionId: String?, receiverKey: Data, senderId: String,
                                sourceTag: String? = nil) throws {
        let fields = try sourceTag != nil ? StreamingControl.receipt.open(body, key: receiverKey) : TrustWire.parse(TrustWire.open(body, operation: "receipt", key: receiverKey),
            keys: ["digest", "fileId", "manifestHash", "receiverId", "senderId", "sessionId", "size", "status", "transferId"])
        guard fields["sourceTag"] as? String == sourceTag, fields["digest"] as? String == metadata.digest, fields["fileId"] as? String == metadata.fileId,
              fields["manifestHash"] as? String == manifestHash, fields["receiverId"] as? String == MacSigningIdentity.deviceId(for: receiverKey),
              fields["senderId"] as? String == senderId,
              let receiptSession = fields["sessionId"] as? String, sessionId == nil || receiptSession == sessionId,
              try TransferManifest.integer(fields["size"]) == metadata.size, fields["status"] as? String == "saved",
              fields["transferId"] as? String == transferId else { throw UploadError.invalidResponse }
        try TrustWire.nonce(receiptSession)
    }
}

extension PhoneUpload {
    /// Historical receipt sessions are accepted only inside a freshly signed, exactly bound page.
    static func validatePage(_ body: Data, manifest: TransferManifest, transferId: String,
                             start: Int, sessionId: String, receiverKey: Data, senderId: String) throws -> [String: Data] {
        let fields = try TrustWire.parse(TrustWire.open(body, operation: manifest.receiptOperation, key: receiverKey),
            keys: ["manifestHash", "nextIndex", "receipts", "sessionId", "startIndex", "transferId"])
        guard (0...manifest.files.count).contains(start),
              fields["manifestHash"] as? String == manifest.hash,
              fields["sessionId"] as? String == sessionId, fields["transferId"] as? String == transferId,
              try TransferManifest.integer(fields["startIndex"]) == start,
              try TransferManifest.integer(fields["nextIndex"]) == min(start + 100, manifest.files.count),
              let entries = fields["receipts"] as? [[String: Any]], entries.count <= 100 else { throw UploadError.invalidResponse }
        let end = min(start + 100, manifest.files.count)
        var last = start - 1
        var result: [String: Data] = [:]
        for entry in entries {
            let receipt = try TrustWire.canonical(entry)
            let payload = try manifest.streaming ? StreamingControl.receipt.open(receipt, key: receiverKey) : TrustWire.parse(TrustWire.open(receipt, operation: "receipt", key: receiverKey),
                keys: ["digest", "fileId", "manifestHash", "receiverId", "senderId", "sessionId", "size", "status", "transferId"])
            guard let id = payload["fileId"] as? String,
                  let index = manifest.files.firstIndex(where: { $0.fileId == id }),
                  index > last, index >= start, index < end else { throw UploadError.invalidResponse }
            try validateReceipt(receipt, metadata: manifest.files[index], manifestHash: manifest.hash,
                transferId: transferId, sessionId: nil, receiverKey: receiverKey, senderId: senderId,
                sourceTag: manifest.streaming ? manifest.tags[index] : nil)
            result[id] = receipt; last = index
        }
        return result
    }
    func savedReceipts(manifest: TransferManifest, transferId: String, start: Int,
                       identity: MacSigningIdentity) async throws -> [String: Data] {
        guard let authenticated else { throw TrustWire.Failure.revoked }
        let payload = try TrustWire.canonical(["manifestHash": manifest.hash, "sessionId": authenticated.sessionId,
                                              "startIndex": start, "transferId": transferId])
        let (body, response) = try await trustRequest(manifest.receiptOperation, body: TrustWire.envelope(manifest.receiptOperation, payload: payload, signer: identity))
        guard response.statusCode == 200 else { throw UploadError.rejected(response.statusCode) }
        return try Self.validatePage(body, manifest: manifest, transferId: transferId, start: start,
            sessionId: authenticated.sessionId, receiverKey: authenticated.receiverKey, senderId: identity.deviceId)
    }
    func cancel(transferId: String, identity: MacSigningIdentity) async throws {
        guard let authenticated else { return }
        // Use a separate session so the file connection can be torn down immediately.
        let control = PhoneUpload(endpoint: endpoint, pin: pin, configuration: configuration)
        defer { control.close() }
        let payload = try TrustWire.canonical(["sessionId": authenticated.sessionId, "transferId": transferId])
        let (body, response) = try await control.trustRequest("cancel", body: TrustWire.envelope("cancel", payload: payload, signer: identity))
        guard response.statusCode == 200 else { throw UploadError.rejected(response.statusCode) }
        let reply = try TrustWire.open(body, operation: "cancel", key: authenticated.receiverKey)
        guard reply == payload else { throw UploadError.invalidResponse }
    }
}

/// Clipboard payloads fit inside the existing signed-message envelope limit.
struct ClipboardItem {
    static let limit = 2 * 1024 * 1024
    let kind: String
    let bytes: Data

    init(kind: String, bytes: Data) throws {
        guard !bytes.isEmpty, bytes.count <= Self.limit else { throw TrustWire.Failure.invalidMessage }
        switch kind {
        case "text":
            guard String(data: bytes, encoding: .utf8) != nil else { throw TrustWire.Failure.invalidMessage }
        case "image":
            guard let source = CGImageSourceCreateWithData(bytes as CFData, nil),
                  let type = CGImageSourceGetType(source) as String?, ["public.png", "public.jpeg"].contains(type),
                  let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
                  let width = properties[kCGImagePropertyPixelWidth] as? Int,
                  let height = properties[kCGImagePropertyPixelHeight] as? Int,
                  (1...2048).contains(width), (1...2048).contains(height),
                  CGImageSourceCreateImageAtIndex(source, 0, nil) != nil else {
                throw TrustWire.Failure.invalidMessage
            }
        default: throw TrustWire.Failure.invalidMessage
        }
        self.kind = kind
        self.bytes = bytes
    }

    static func decode(kind: String, data: String) throws -> Self? {
        if kind == "none", data.isEmpty { return nil }
        return try Self(kind: kind, bytes: TrustWire.decode(data))
    }

    static func image(_ bytes: Data) -> Self? {
        guard let source = CGImageSourceCreateWithData(bytes as CFData, nil),
              let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: 2048
              ] as CFDictionary) else { return nil }
        for type in ["public.png", "public.jpeg"] {
            let data = NSMutableData()
            guard let destination = CGImageDestinationCreateWithData(data, type as CFString, 1, nil) else { continue }
            CGImageDestinationAddImage(destination, image, [kCGImageDestinationLossyCompressionQuality: 0.8] as CFDictionary)
            if CGImageDestinationFinalize(destination), let item = try? Self(kind: "image", bytes: data as Data) { return item }
        }
        return nil
    }
}

extension PhoneUpload {
    func syncClipboard(identity: MacSigningIdentity, cursor: String, sequence: Int,
                       item: ClipboardItem?) async throws -> (String, ClipboardItem?) {
        guard let authenticated else { throw UploadError.invalidResponse }
        let payload = try TrustWire.canonical(["sessionId": authenticated.sessionId, "sequence": String(sequence),
            "cursor": cursor, "kind": item?.kind ?? "none", "data": TrustWire.encode(item?.bytes ?? Data())])
        let (data, response) = try await trustRequest("clipboard",
            body: TrustWire.envelope("clipboard", payload: payload, signer: identity))
        guard response.statusCode == 200 else { throw UploadError.rejected(response.statusCode) }
        let fields = try TrustWire.parse(data, keys: ["cursor", "kind", "data"])
        guard let next = fields["cursor"] as? String, try TrustWire.decode(next).count == 32,
              let kind = fields["kind"] as? String, let encoded = fields["data"] as? String else {
            throw UploadError.invalidResponse
        }
        return try (next, ClipboardItem.decode(kind: kind, data: encoded))
    }
}
