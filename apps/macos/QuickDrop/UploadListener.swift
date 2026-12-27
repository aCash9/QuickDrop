import CryptoKit
import Foundation
import Network
import Security

final class UploadListener {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "QuickDrop.listener")
    private let worker = DispatchQueue(label: "QuickDrop.upload", attributes: .concurrent)
    private let store: ReceivedFileStore
    // Only the listener queue admits and removes connections. Membership owns the slot.
    private static let capacity = 8
    private let legacyLock = NSLock()
    private var grant: (token: String, remaining: Int, expires: DispatchTime)?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var manifests: ManifestReceiver?
    #if os(macOS)
    var exchangeClipboard: (@MainActor (MacTrustHandshake.Session, [String: Any]) throws -> Data)?
    #endif
    var receiveIssue: ((String, String) -> Void)?
    var presentManifest: ((IncomingConsent) -> Void)?
    private var stopped = false
    private var trustHandshake: MacTrustHandshake?
    let fingerprint: String

    #if os(macOS)
    convenience init(identityFile: URL, password: String, destination: URL) throws {
        var items: CFArray?
        var options: [CFString: Any] = [kSecImportExportPassphrase: password]
        if #available(macOS 15, *) { options[kSecImportToMemoryOnly] = true }
        let status = SecPKCS12Import(try Data(contentsOf: identityFile) as CFData,
                                     options as CFDictionary, &items)
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        guard let item = (items as? [[String: Any]])?.first,
              let rawIdentity = item[kSecImportItemIdentity as String] else { throw Failure.identity }
        let identity = rawIdentity as! SecIdentity
        try self.init(identity: identity, destination: destination)
    }
    #endif

    init(identity: SecIdentity, destination: URL) throws {
        var certificate: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess,
              let certificate, let tlsIdentity = sec_identity_create(identity) else { throw Failure.identity }
        fingerprint = SHA256.hash(data: SecCertificateCopyData(certificate) as Data)
            .map { String(format: "%02x", $0) }.joined()

        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, tlsIdentity)
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        #if QUICKDROP_LISTENER_TEST
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters, on: .any)
        #else
        listener = try NWListener(using: parameters, on: 8765)
        #endif
        store = ReceivedFileStore(directory: destination)
    }

    static func discoveryFields(fingerprint: String, supportsV2: Bool) -> [String: String] {
        var fields = ["id": fingerprint]
        if supportsV2 { fields["versions"] = "1,2" }
        return fields
    }

    func start(state: @escaping (NWListener.State) -> Void,
               trust: MacTrustHandshake? = nil,
               manifests: ManifestReceiver? = nil,
               confirmPairing: @escaping (String, String, @escaping (Bool) -> Void) -> Void = { _, _, reply in reply(false) },
               approve: @escaping (String, Int, String?, @escaping (Bool) -> Void) -> Void,
               saved: @escaping (URL) -> Void) {
        trustHandshake = trust
        self.manifests = manifests
        #if !QUICKDROP_LISTENER_TEST
        var fields = Self.discoveryFields(fingerprint: fingerprint, supportsV2: trust != nil && manifests != nil)
        if let trust, manifests != nil { fields["proof"] = try? trust.routeProof(fingerprint) }
        #if os(iOS)
        fields["platform"] = "ios"
        #endif
        listener.service = NWListener.Service(name: Host.current().localizedName, type: "_quickdrop._tcp",
                                             txtRecord: NWTXTRecord(fields))
        #if os(iOS)
        phoneService = NetService(domain: "local.", type: "_quickdrop-phone._tcp.", name: "iPhone", port: 8765)
        phoneService?.setTXTRecord(NetService.data(fromTXTRecord: fields.mapValues { Data($0.utf8) }))
        phoneService?.publish()
        #endif
        #endif
        listener.stateUpdateHandler = state
        listener.newConnectionHandler = { [weak self] connection in
            guard let self, !self.stopped, self.connections.count < Self.capacity else {
                connection.cancel()
                return
            }
            self.connections[ObjectIdentifier(connection)] = connection
            connection.stateUpdateHandler = { [weak self, weak connection] state in
                guard let self, let connection else { return }
                switch state {
                case .failed, .cancelled: self.finish(connection)
                default: break
                }
            }
            connection.start(queue: self.queue)
            self.worker.async {
                self.handle(connection, confirmPairing: confirmPairing, approve: approve, saved: saved)
            }
        }
        listener.start(queue: queue)
    }

    #if os(iOS)
    private var phoneService: NetService?
    #endif
    func stop() {
        #if os(iOS)
        phoneService?.stop()
        #endif
        trustHandshake?.stop()
        manifests?.revoke()
        queue.async {
            self.stopped = true
            self.listener.cancel()
            for connection in Array(self.connections.values) { self.finish(connection) }
        }
    }

    #if QUICKDROP_LISTENER_TEST
    var testPort: UInt16? { listener.port?.rawValue }
    var activeCount: Int { queue.sync { connections.count } }
    #endif

    private func finish(_ connection: NWConnection) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard connections.removeValue(forKey: ObjectIdentifier(connection)) != nil else { return }
        connection.stateUpdateHandler = nil
        connection.cancel()
    }

    private func handle(_ connection: NWConnection, confirmPairing: @escaping (String, String, @escaping (Bool) -> Void) -> Void,
                        approve: (String, Int, String?, @escaping (Bool) -> Void) -> Void,
                        saved: (URL) -> Void) {

        var response = "400 Bad Request"
        var responseHeaders = ""
        var responseBody = Data()
        let deadline = DispatchTime.now() + .seconds(600)
        do {
            let delimiter = Data("\r\n\r\n".utf8)
            var buffered = Data()
            while buffered.range(of: delimiter) == nil {
                guard buffered.count < 16384 else { throw Failure.request }
                buffered.append(try read(connection, maximum: 16384, deadline: deadline))
            }
            guard let boundary = buffered.range(of: delimiter), boundary.lowerBound <= 16384,
                  let header = String(data: buffered.prefix(boundary.lowerBound), encoding: .utf8) else {
                throw Failure.request
            }
            let lines = header.components(separatedBy: "\r\n")
            let offer = lines.first == "POST /v1/offers HTTP/1.1"
            let v2Hello = lines.first == "POST /v2/hello HTTP/1.1"
            let v2Authenticate = lines.first == "POST /v2/authenticate HTTP/1.1"
            let operation = lines.first?.split(separator: " ").dropFirst().first.map(String.init) ?? ""
            let streamPaths = ["/v2/stream-offers", "/v2/stream-chunks", "/v2/stream-status", "/v2/stream-receipts", "/v2/stream-finish"]
            let streaming = StreamingOffer.enabled && streamPaths.contains(operation)
            let v2Transfer = (streaming || ["/v2/offers", "/v2/files", "/v2/receipts", "/v2/cancel"].contains(operation)) && lines.first == "POST \(operation) HTTP/1.1"
            #if os(macOS)
            let clipboardHello = lines.first == "POST /v2/clipboard-hello HTTP/1.1"
            let clipboard = lines.first == "POST /v2/clipboard HTTP/1.1"
            #else
            let clipboardHello = false
            let clipboard = false
            #endif
            let capabilities = lines.first == "GET /v2/capabilities HTTP/1.1"
            guard capabilities || clipboard || clipboardHello || v2Transfer || offer || lines.first == "POST /v1/files HTTP/1.1" || v2Hello || v2Authenticate else {
                throw Failure.request
            }
            var fields: [String: String] = [:]
            for line in lines.dropFirst() {
                let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                guard parts.count == 2 else { throw Failure.request }
                let key = parts[0].lowercased()
                guard fields[key] == nil else { throw Failure.request }
                fields[key] = parts[1].trimmingCharacters(in: .whitespaces)
            }
            #if os(macOS)
            if clipboard {
                guard let manifests, let exchangeClipboard, fields["transfer-encoding"] == nil,
                      fields["expect"] == nil, fields["authorization"] == nil,
                      fields["content-type"] == "application/json",
                      let length = fields["content-length"].flatMap(Int.init), (1...4_194_304).contains(length)
                else { throw Failure.request }
                var body = Data(buffered.suffix(from: boundary.upperBound))
                guard body.count <= length else { throw Failure.request }
                let clipboardDeadline = DispatchTime.now() + .seconds(5)
                while body.count < length {
                    body.append(try read(connection, maximum: min(65536, length - body.count), deadline: clipboardDeadline))
                }
                guard let (session, payload) = try? manifests.session(body, operation: "clipboard") else {
                    reply(connection, status: "403 Forbidden", body: Data())
                    return
                }
                Task { @MainActor in
                    do {
                        let result = try exchangeClipboard(session, payload)
                        self.reply(connection, status: "200 OK", body: result)
                    } catch {
                        self.reply(connection, status: "403 Forbidden", body: Data())
                    }
                }
                return
            }
            #endif
            if capabilities {
                guard manifests != nil else { response = "426 Upgrade Required"; throw Failure.request }
                response = "200 OK"
                responseBody = try TrustWire.canonical(["features": ["mutual-p256", "manifest", "receipts"] + (StreamingOffer.enabled ? [StreamingOffer.mode] : []), "versions": [2]])
                responseHeaders = "Content-Type: application/json\r\n"
                throw Failure.request
            }
            if v2Transfer {
                guard let manifests, fields["transfer-encoding"] == nil, fields["expect"] == nil,
                      fields["authorization"] == nil, let length = fields["content-length"].flatMap(Int64.init), length >= 0 else { throw Failure.request }
                let op = String(operation.dropFirst(4))
                var body = Data(buffered.suffix(from: boundary.upperBound))
                guard body.count <= length else { throw Failure.request }
                var authenticated: MacTrustHandshake.Session?
                do {
                    if streaming {
                        guard fields["content-encoding"] == nil, fields["trailer"] == nil,
                              fields["content-length"] == String(length) else { throw Failure.request }
                    }
                    if op == "stream-chunks" {
                        guard (1...1_048_576).contains(length), fields["content-type"] == "application/octet-stream",
                              let encoded = fields["quickdrop-proof"], encoded.count <= 12000 else { throw Failure.request }
                        let proof = try TrustWire.decode(encoded)
                        authenticated = try manifests.session(proof, operation: op).0
                        let result = try manifests.stream(proof, operation: op, length: Int(length)) {
                            while body.count < length {
                                body.append(try self.read(connection, maximum: min(65536, Int(length) - body.count), deadline: deadline))
                            }
                            return body
                        }
                        response = Self.status(result.0); responseBody = result.1
                    } else if op == "files" {
                        guard length <= 1_073_741_824, fields["content-type"] == "application/octet-stream",
                              let encoded = fields["quickdrop-proof"], encoded.count <= 12000 else { throw Failure.request }
                        let proof = try TrustWire.decode(encoded)
                        authenticated = try manifests.session(proof, operation: op).0
                        var remaining = length
                        let result = try manifests.upload(proof, length: length) {
                            guard remaining > 0 || !body.isEmpty else { return nil }
                            let chunk: Data
                            if !body.isEmpty { chunk = body; body.removeAll() }
                            else { chunk = try self.read(connection, maximum: Int(min(remaining, 65536)), deadline: deadline) }
                            remaining -= Int64(chunk.count)
                            return chunk
                        }
                        response = Self.status(result.0); responseBody = result.1
                        if let url = result.2 { saved(url) }
                    } else {
                        guard (1...4_194_304).contains(length) else { throw Failure.request }
                        while body.count < length { body.append(try read(connection, maximum: Int(min(65536, length - Int64(body.count))), deadline: deadline)) }
                        authenticated = try manifests.session(body, operation: op).0
                        if op == "offers" || op == "stream-offers" {
                            let offer = try manifests.begin(body, streaming: streaming)
                            DispatchQueue.main.async { self.presentManifest?(offer.consent) }
                            Task {
                                let timer = Task {
                                    try? await Task.sleep(for: .seconds(max(0, offer.deadline - ProcessInfo.processInfo.systemUptime)))
                                    if !Task.isCancelled { offer.consent.decision.resolve("expired") }
                                }
                                let decision = await offer.consent.decision.value()
                                timer.cancel()
                                do {
                                    let result = try manifests.finish(offer, decision: decision)
                                    if decision == "expired" {
                                        self.receiveIssue?("Request expired", "The approval window closed. No files were sent.")
                                    }
                                    self.reply(connection, status: Self.status(result.0), body: result.1)
                                } catch {
                                    self.replyError(connection, error: error, operation: op, session: offer.session, manifests: manifests)
                                }
                            }
                            return
                        }
                        if streaming {
                            let result = try manifests.stream(body, operation: op)
                            response = Self.status(result.0); responseBody = result.1
                            if let url = result.2 { saved(url) }
                        } else {
                            responseBody = try manifests.control(body, operation: op)
                            response = "200 OK"
                        }
                    }
                    responseHeaders = "Content-Type: application/json\r\n"
                } catch {
                    replyError(connection, error: error, operation: op, session: authenticated, manifests: manifests)
                    return
                }
                throw Failure.request
            }
            if v2Hello || clipboardHello || v2Authenticate {
                guard let trustHandshake, fields["transfer-encoding"] == nil,
                      fields["authorization"] == nil,
                      let length = fields["content-length"].flatMap(Int.init),
                      (1...4_194_304).contains(length) else { throw Failure.request }
                var body = Data(buffered.suffix(from: boundary.upperBound))
                guard body.count <= length else { throw Failure.request }
                while body.count < length {
                    body.append(try read(connection, maximum: min(65536, length - body.count), deadline: deadline))
                }
                do {
                    if v2Hello || clipboardHello {
                        responseBody = try trustHandshake.hello(body, tlsPin: fingerprint,
                            receiverName: Host.current().localizedName ?? "Mac", knownOnly: clipboardHello) { name, code, reply in
                            DispatchQueue.main.async { confirmPairing(name, code, reply) }
                        }
                    } else {
                        responseBody = try trustHandshake.authenticate(body)
                    }
                    response = "200 OK"
                    responseHeaders = "Content-Type: application/json\r\n"
                } catch TrustWire.Failure.busy {
                    response = "429 Too Many Requests"
                } catch TrustWire.Failure.expired {
                    response = "403 Forbidden"
                } catch TrustWire.Failure.revoked {
                    response = "403 Forbidden"
                } catch {
                    response = "400 Bad Request"
                }
                throw Failure.request
            }
            legacyLock.lock()
            defer { legacyLock.unlock() }
            if offer {
                guard buffered.count == boundary.upperBound, fields["content-length"] == "0",
                      fields["transfer-encoding"] == nil,
                      let count = fields["quickdrop-count"].flatMap(Int.init), (1...10000).contains(count),
                      let encodedSender = fields["quickdrop-sender"].flatMap(Self.decode), encodedSender.count <= 120,
                      let sender = String(data: encodedSender, encoding: .utf8), !sender.isEmpty,
                      sender.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else {
                    throw Failure.request
                }
                let challenge = fields["quickdrop-pairing"]
                if let challenge, challenge.range(of: "^[a-f0-9]{32}$", options: .regularExpression) == nil {
                    throw Failure.request
                }
                let code = challenge.map { pairingCode(fingerprint, $0) }
                let decision = Approval()
                approve(sender, count, code) { decision.resolve($0) }
                guard decision.wait() else {
                    response = "403 Forbidden"
                    throw Failure.request
                }
                let token = try Self.makeToken()
                grant = (token, count, .now() + .seconds(900))
                response = "201 Created"
                responseHeaders = "QuickDrop-Token: " + token + "\r\n"
                throw Failure.request
            }
            guard var current = grant, DispatchTime.now() < current.expires, current.remaining > 0,
                  fields["authorization"] == "Bearer " + current.token else {
                response = "401 Unauthorized"
                throw Failure.request
            }
            guard fields["transfer-encoding"] == nil, fields["expect"] == nil,
                  fields["content-type"] == "application/octet-stream",
                  let length = fields["content-length"].flatMap(Int64.init), length >= 0,
                  let filename = fields["quickdrop-name"].flatMap(Self.decode), filename.count <= 255,
                  let name = String(data: filename, encoding: .utf8),
                  let checksum = fields["quickdrop-sha256"].flatMap(Self.decode), checksum.count == 32 else {
                throw Failure.request
            }
            guard length <= 1_073_741_824 else {
                response = "413 Payload Too Large"
                throw Failure.request
            }
            current.remaining -= 1
            grant = current.remaining == 0 ? nil : current
            var prefetched = Data(buffered.suffix(from: boundary.upperBound))
            var remaining = length
            let file = try store.save(named: name, expectedSize: length, expectedDigestBytes: checksum) {
                guard remaining > 0 || !prefetched.isEmpty else { return nil }
                let chunk: Data
                if !prefetched.isEmpty {
                    chunk = prefetched
                    prefetched.removeAll()
                } else {
                    chunk = try self.read(connection, maximum: Int(min(remaining, 65536)), deadline: deadline)
                }
                remaining -= Int64(chunk.count)
                return chunk
            }
            saved(file)
            response = "201 Created"
        } catch ReceivedFileStore.SaveError.checksumMismatch {
            response = "422 Unprocessable Content"
        } catch ReceivedFileStore.SaveError.sizeMismatch {
            response = "422 Unprocessable Content"
        } catch is Failure {
            // The response was selected during validation.
        } catch {
            response = "500 Internal Server Error"
        }

        reply(connection, status: response, body: responseBody, headers: responseHeaders)
    }

    private static func status(_ code: Int) -> String {
        let reasons = [200: "OK", 201: "Created", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 409: "Conflict", 410: "Gone", 413: "Payload Too Large", 422: "Unprocessable Content", 429: "Too Many Requests", 507: "Insufficient Storage"]
        return "\(code) \(reasons[code] ?? "Internal Server Error")"
    }
    private func replyError(_ connection: NWConnection, error: Error, operation: String,
                            session: MacTrustHandshake.Session?, manifests: ManifestReceiver) {
        var failure = error as? TransferFailure ?? TransferFailure(400, "invalid-request")
        if let trustError = error as? TrustWire.Failure, trustError == .invalidSignature || trustError == .revoked || trustError == .expired {
            failure = TransferFailure(401, "invalid-proof")
        }
        if error is ReceivedFileStore.SaveError { failure = TransferFailure(422, "invalid-content") }
        let ns = error as NSError
        if ns.domain == NSPOSIXErrorDomain && ns.code == Int(ENOSPC) || ns.domain == NSCocoaErrorDomain && ns.code == NSFileWriteOutOfSpaceError {
            failure = TransferFailure(507, "insufficient-storage")
        }
        if session != nil {
            switch failure.code {
            case "insufficient-storage":
                receiveIssue?("Low storage", "Free up space in storage settings, then ask the sender to send again.")
            case "offer-conflict", "offer-limit":
                receiveIssue?("Already receiving", "Finish the current request before accepting another.")
            case "invalid-content":
                receiveIssue?("File check failed", "The file wasn’t saved. Select the original and send it again.")
            case "grant-revoked":
                receiveIssue?("Transfer cancelled", "Check Downloads for any files saved before cancellation.")
            default:
                if operation == "files" && (ns.domain == NSCocoaErrorDomain || ns.domain == NSPOSIXErrorDomain) {
                    receiveIssue?("Couldn’t save the file", "Check available space and Downloads access.")
                }
            }
        }
        let body = session.flatMap { try? manifests.sign("error", ["code": failure.code, "operation": operation, "sessionId": $0.id]) } ?? Data()
        reply(connection, status: Self.status(failure.status), body: body)
    }
    private func reply(_ connection: NWConnection, status: String, body: Data, headers: String = "Content-Type: application/json\r\n") {
        let reply = Data("HTTP/1.1 \(status)\r\n\(headers)Content-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8) + body
        queue.async { [self, connection] in
            guard self.connections[ObjectIdentifier(connection)] != nil else { return }
            // A failed TLS transport may never deliver a send completion.
            self.queue.asyncAfter(deadline: .now() + .seconds(15)) { [weak self, weak connection] in
                if let connection { self?.finish(connection) }
            }
            connection.send(content: reply, completion: .contentProcessed { [weak self, weak connection] _ in
                guard let self, let connection else { return }
                self.queue.async { self.finish(connection) }
            })
        }
    }

    private func read(_ connection: NWConnection, maximum: Int, deadline: DispatchTime) throws -> Data {
        let result = ReadResult()
        connection.receive(minimumIncompleteLength: 1, maximumLength: maximum) { data, _, _, _ in
            result.data = data
            result.ready.signal()
        }
        guard result.ready.wait(timeout: min(deadline, .now() + .seconds(15))) == .success,
              let data = result.data, !data.isEmpty else {
            // The first read also bounds the TLS handshake. EOF has no response to send.
            queue.async { self.finish(connection) }
            throw Failure.request
        }
        return data
    }

    private static func makeToken() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw Failure.identity
        }
        return Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func decode(_ value: String) -> Data? {
        let standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: standard + String(repeating: "=", count: (4 - standard.count % 4) % 4))
    }

    private final class ReadResult: @unchecked Sendable {
        let ready = DispatchSemaphore(value: 0)
        var data: Data?
    }

    enum Failure: Error { case identity, request }
}
