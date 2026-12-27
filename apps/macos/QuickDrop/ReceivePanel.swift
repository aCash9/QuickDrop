import CoreImage.CIFilterBuiltins
import SwiftUI
import Network

@MainActor
final class ReceivePanel: ObservableObject {
    @Published private(set) var trustedDevices: [TrustedDevice] = []
    @Published private(set) var trustStatus: String?
    #if os(macOS)
    @Published private(set) var clipboardPeers = Set(UserDefaults.standard.stringArray(forKey: "clipboardPeers") ?? [])
    private var clipboardBaselines: [String: Int] = [:]
    private var clipboardCount = NSPasteboard.general.changeCount
    private var clipboardIsLocal = false
    private var clipboardCursor: String?

    func setClipboard(_ enabled: Bool, for peer: String) {
        if enabled {
            clipboardBaselines[peer] = NSPasteboard.general.changeCount
            clipboardPeers.insert(peer)
        } else {
            clipboardPeers.remove(peer)
            clipboardBaselines.removeValue(forKey: peer)
        }
        UserDefaults.standard.set(clipboardPeers.sorted(), forKey: "clipboardPeers")
    }

    private func exchangeClipboard(_ session: MacTrustHandshake.Session, payload: [String: Any]) throws -> Data {
        guard clipboardPeers.contains(session.peerId), let trustHandshake,
              Set(payload.keys) == ["sessionId", "sequence", "cursor", "kind", "data"],
              let rawSequence = payload["sequence"] as? String, let sequence = Int(rawSequence),
              rawSequence == String(sequence), sequence > 0,
              let cursor = payload["cursor"] as? String, cursor.isEmpty || (try? TrustWire.decode(cursor).count) == 32,
              let kind = payload["kind"] as? String, let data = payload["data"] as? String else {
            throw TrustWire.Failure.revoked
        }
        let incoming = try ClipboardItem.decode(kind: kind, data: data)
        return try trustHandshake.withClipboardSession(session.id, sequence: sequence) {
            let board = NSPasteboard.general
            if board.changeCount != clipboardCount {
                clipboardCount = board.changeCount
                clipboardIsLocal = true
                clipboardCursor = nil
            }
            var outgoing: ClipboardItem?
            if let incoming {
                let type: NSPasteboard.PasteboardType
                switch incoming.kind {
                case "text": type = .string
                default: type = incoming.bytes.starts(with: [137, 80, 78, 71]) ? .png : .init("public.jpeg")
                }
                let item = NSPasteboardItem()
                guard item.setData(incoming.bytes, forType: type) else { throw TrustWire.Failure.invalidMessage }
                board.clearContents()
                guard board.writeObjects([item]) else { throw TrustWire.Failure.invalidMessage }
                clipboardCount = board.changeCount
                clipboardIsLocal = false
                clipboardCursor = nil
            }
            let next: String
            if let clipboardCursor { next = clipboardCursor }
            else {
                next = try TrustWire.random()
                clipboardCursor = next
            }
            if incoming == nil, clipboardIsLocal, clipboardBaselines[session.peerId] != clipboardCount, cursor != next {
                if let type = board.availableType(from: [.png, .tiff, .init("public.jpeg"), .init("public.heic")]),
                   let image = board.data(forType: type) {
                    outgoing = ClipboardItem.image(image)
                } else if let text = board.string(forType: .string) {
                    outgoing = try? ClipboardItem(kind: "text", bytes: Data(text.utf8))
                }
            }
            if board.changeCount != clipboardCount { outgoing = nil }
            return try TrustWire.canonical(["cursor": next, "kind": outgoing?.kind ?? "none",
                "data": TrustWire.encode(outgoing?.bytes ?? Data())])
        }
    }
    #endif

    let trustStore: MacTrustStore
    init(trustStore: MacTrustStore = MacTrustStore(),
         outgoingRecovery: OutgoingRecovery = OutgoingRecovery(url: OutgoingRecovery.defaultURL)) {
        self.trustStore = trustStore
        self.outgoingRecovery = outgoingRecovery
    }
    var signingIdentity: MacSigningIdentity?
    private var trustHandshake: MacTrustHandshake?
    let phones = NearbyPhones()
    @Published private(set) var receiver: UploadListener?
    @Published private(set) var savedBatch: (sender: String, files: [TransferManifest.File], finalURL: URL)?
    @Published private(set) var lastSaved: URL?
    @Published private(set) var status = "Availability paused"
    @Published var sendStatus = ""
    @Published var receipt: String?
    var receiptTimer: Task<Void, Never>?
    @Published var sending = false
    @Published var transferDevice = ""
    @Published var completedFiles = 0
    @Published var totalFiles = 0
    struct LegacyConsent: Identifiable {
        let id = UUID()
        let sender: String
        let count: Int
        let code: String?
        let decision: ConsentDecision
    }
    @Published var legacyIncoming: [LegacyConsent] = []
    @Published var incoming: [IncomingConsent] = []
    struct Comparison: Identifiable {
        let id = UUID()
        let name: String
        let code: String
        let decision: ConsentDecision
    }
    @Published var comparisons: [Comparison] = []
    var activeUploader: PhoneUpload?
    var outgoingTask: Task<Void, Never>?
    var outgoingGeneration = UUID()
    let outgoingRecovery: OutgoingRecovery
    @Published var outgoingBatch: OutgoingBatch?
    @Published var recoveryError: String?
    @Published var networkRevision = 0
    @Published var byteProgress = 0.0
    @Published var progressDetail = ""
    var meter: TransferMeter?
    @Published var availability = AvailabilityRecovery(paused: true)
    private var pathMonitor: NWPathMonitor?
    private var workspaceObservers: [NSObjectProtocol] = []
    private var recoveryTimer: Task<Void, Never>?

    @Published var legacyPairing: String?
    var showPanel: (() -> Void)?
    var notifyRequest: ((String, String) -> Void)?
    @Published private(set) var receiving: ManifestReceiver.Progress?
    func stopReceiving(_ id: String) { manifestReceiver?.stopReceiving(id) }

    private var manifestReceiver: ManifestReceiver?
    private var receiverRetiring = false
    #if os(macOS)
    var pairingPanel: NSPanel?
    @Published var qr: (image: NSImage, link: String)?
    #else
    @Published var qr: (image: UIImage, link: String)?
    #endif
    @Published var receiveIssue: (title: String, detail: String)?
    @Published var pairingResult: String?
    @Published var pairingName: String?
    private var pairingTask: Task<Void, Never>?

    func cancelPairing() {
        guard pairing else { return }
        pairingTask?.cancel()
        activeUploader?.close()
    }

    func start() {
        availability.paused = false
        UserDefaults.standard.set(false, forKey: "nearby-paused")
        startReceiver()
    }

    private func startReceiver() {
        guard availability.shouldRun, receiver == nil, !receiverRetiring else { return }
        provisionSigningIdentity()
        trustStore.onVerify = { [weak self] in
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.trustedDevices = self.trustStore.devices
            }
        }
        do {
            let manager = FileManager.default
            let support = try manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                          appropriateFor: nil, create: false)
            #if QUICKDROP_COMMUNITY
            let directory = support.appendingPathComponent("QuickDrop Community")
            if !manager.fileExists(atPath: directory.appendingPathComponent("receiver.p12").path),
               let script = Bundle.main.path(forResource: "setup-receiver", ofType: "sh") {
                let setup = Process()
                setup.executableURL = URL(fileURLWithPath: "/bin/sh")
                setup.arguments = [script, "--community"]
                try setup.run()
                setup.waitUntilExit()
            }
            #else
            let directory = support.appendingPathComponent("QuickDrop")
            #endif
            #if os(iOS)
            guard signingIdentity != nil else { throw TrustWire.Failure.revoked }
            try manager.createDirectory(at: directory, withIntermediateDirectories: true)
            let downloads = URL.documentsDirectory
            let listener = try UploadListener(identity: PhoneTLS.identity(), destination: downloads)
            #else
            let identity = directory.appendingPathComponent("receiver.p12")
            guard manager.fileExists(atPath: identity.path) else {
                status = "Set up the receiver identity using the README."
                return
            }
            let downloads = try manager.url(for: .downloadsDirectory, in: .userDomainMask,
                                            appropriateFor: nil, create: true)
            let listener = try UploadListener(identityFile: identity, password: "quickdrop-local", destination: downloads)
            #endif
            if let signingIdentity {
                trustHandshake = MacTrustHandshake(identity: signingIdentity, store: trustStore)
                if let trustHandshake {
                    manifestReceiver = try ManifestReceiver(identity: signingIdentity, trust: trustHandshake, directory: downloads,
                        recovery: directory.appendingPathComponent("v2-recovery.json"))
                    manifestReceiver?.onBatchSaved = { [weak self, weak manifestReceiver] peer, files, url in
                        DispatchQueue.main.async {
                            guard let self, let manifestReceiver, self.manifestReceiver === manifestReceiver else { return }
                            self.savedBatch = (peer, files, url)
                        }
                    }
                    manifestReceiver?.onSenderCancelled = { [weak self, weak manifestReceiver] sender in
                        DispatchQueue.main.async {
                            guard let self, let manifestReceiver, self.manifestReceiver === manifestReceiver else { return }
                            self.receiveIssue = ("Transfer cancelled", "\(sender) cancelled the transfer. Files already saved are in Downloads.")
                        }
                    }
                    manifestReceiver?.onProgress = { [weak self, weak manifestReceiver] value in
                        DispatchQueue.main.async {
                            guard let self, let manifestReceiver, self.manifestReceiver === manifestReceiver else { return }
                            self.receiving = value
                        }
                    }
                }
                trustStore.onForget = { [weak self] ids in
                    self?.comparisons.forEach { $0.decision.resolve("declined") }
                    self?.incoming.filter { ids.contains($0.deviceId) }.forEach { $0.decision.resolve("declined") }
                    self?.cancelOutgoing()
                    self?.activeUploader?.close()
                    self?.trustHandshake?.forget(ids)
                    self?.manifestReceiver?.revoke(ids)
                }
            }
            listener.receiveIssue = { [weak self, weak listener] title, detail in
                DispatchQueue.main.async {
                    guard let self, let listener, self.receiver === listener else { return }
                    self.receiveIssue = (title, detail)
                }
            }
            #if os(macOS)
            listener.exchangeClipboard = { [weak self, weak listener] session, payload in
                guard let self, let listener, self.receiver === listener else { throw TrustWire.Failure.revoked }
                return try self.exchangeClipboard(session, payload: payload)
            }
            #endif
            listener.presentManifest = { [weak self] consent in self?.present(consent) }
            receiver = listener
            if let proof = try? trustHandshake?.routeProof(listener.fingerprint) {
                let name = Host.current().localizedName ?? "Mac"
                let label = name.utf8.count <= 128 ? name : "Mac"
                phones.announcement = try? TrustWire.canonical(["name": TrustWire.encode(Data(label.utf8)),
                    "id": listener.fingerprint, "proof": proof])
            }
            phones.start()
            status = "Starting receiver…"
            listener.start(state: { [weak self, weak listener] state in
                DispatchQueue.main.async {
                    guard let self, let listener, self.receiver === listener else { return }
                    switch state {
                    case .ready:
                        self.status = "Visible on this local network"
                    case .waiting(let error):
                        self.status = error.localizedDescription
                    case .failed(let error):
                        self.suspendReceiver()
                        self.status = error.localizedDescription
                    default: break
                    }
                }
            }, trust: trustHandshake, manifests: manifestReceiver, confirmPairing: { [weak self] name, code, reply in
                self?.confirmIdentity(name: name, code: code, reply: reply)
            }, approve: { [weak self, weak listener] sender, count, code, reply in
                DispatchQueue.main.async {
                    guard let self, let listener, self.receiver === listener else { reply(false); return }
                    #if os(iOS)
                    reply(false)
                    #else
                    self.ask(sender: sender, count: count, code: code, reply: reply)
                    #endif
                }
            }, saved: { [weak self] file in
                DispatchQueue.main.async {
                    if self?.savedBatch?.finalURL != file { self?.savedBatch = nil }
                    self?.lastSaved = file
                    self?.status = "Saved to Downloads"
                }
            })
        } catch {
            status = "Could not start receiving: \(error.localizedDescription)"
        }
    }

    private func provisionSigningIdentity() {
        do {
            signingIdentity = try MacSigningIdentity()
            trustStatus = nil
        } catch {
            signingIdentity = nil
            trustStatus = "Secure identity unavailable. Verified pairing is off."
        }
        trustedDevices = trustStore.devices
    }

    func forgetDevice(_ id: String) {
        #if os(macOS)
        setClipboard(false, for: id)
        #endif
        trustStore.forget([id])
        trustedDevices = trustStore.devices
    }

    func forgetAllDevices() {
        #if os(macOS)
        clipboardPeers.forEach { setClipboard(false, for: $0) }
        #endif
        trustStore.forgetAll()
        trustedDevices = trustStore.devices
    }

    @Published private(set) var pairing = false

    func verifyIdentity(of phone: NearbyPhones.Phone) {
        guard let signingIdentity, receiver != nil, !pairing, !sending else { return }
        pairing = true
        pairingName = phone.id
        pairingResult = nil
        trustStatus = "Verifying \(phone.id)…"
        pairingTask = Task { [weak self] in
            guard let self else { return }
            let uploader = PhoneUpload(endpoint: phone.endpoint, pin: phone.fingerprint)
            activeUploader = uploader
            defer { uploader.close(); activeUploader = nil; pairing = false; pairingName = nil; pairingTask = nil }
            do {
                try Task.checkCancellation()
                let name = try await uploader.pair(identity: signingIdentity, store: trustStore,
                                                   peerName: phone.id) { [weak self] name, code in
                    await self?.confirmIdentity(name: name, code: code) ?? false
                }
                trustedDevices = trustStore.devices
                pairingResult = "Paired with " + name
                trustStatus = nil
            } catch {
                trustStatus = nil
                if !Task.isCancelled && pairingResult == nil { pairingResult = "Can’t verify this device" }
            }
        }
    }

    func recognize(_ phones: [NearbyPhones.Phone]) {
        for phone in phones {
            guard let proof = phone.proof, trustStore.key(forTLSPin: phone.fingerprint) == nil,
                  let signature = try? TrustWire.decode(proof),
                  let peer = trustStore.devices.first(where: {
                      MacSigningIdentity.verify(signature, operation: "route", payload: Data(phone.fingerprint.utf8), publicKey: $0.publicKey)
                  }) else { continue }
            trustStore.bind(peer.publicKey, toTLSPin: phone.fingerprint)
            objectWillChange.send()
        }
    }

    func verifiedName(for phone: NearbyPhones.Phone) -> String? {
        guard let key = trustStore.key(forTLSPin: phone.fingerprint) else { return nil }
        return trustedDevices.first { $0.publicKey == key }?.displayName
    }

    func confirmIdentity(name: String, code: String) async -> Bool {
        let decision = ConsentDecision()
        confirmIdentity(name: name, code: code) { decision.resolve($0 ? "accepted" : "declined") }
        return await decision.value() == "accepted"
    }

    private func confirmIdentity(name: String, code: String, reply: @escaping (Bool) -> Void) {
        let decision = ConsentDecision()
        let comparison = Comparison(name: name, code: code, decision: decision)
        comparisons.append(comparison)
        decision.onResolve = { [weak self] in
            Task { @MainActor in self?.comparisons.removeAll { $0.id == comparison.id } }
        }
        notifyRequest?(comparison.id.uuidString, "Compare identity codes in QuickDrop")
        Task {
            let timer = Task { try? await Task.sleep(for: .seconds(60)); if !Task.isCancelled { decision.resolve("expired") } }
            let result = await decision.value()
            timer.cancel()
            if result == "expired" { self.pairingResult = "Pairing expired" }
            reply(result == "accepted")
        }
    }

    func present(_ consent: IncomingConsent) {
        guard !consent.decision.resolved, !incoming.contains(where: { $0.id == consent.id }) else { return }
        incoming.append(consent)
        consent.decision.onResolve = { [weak self] in
            Task { @MainActor in self?.incoming.removeAll { $0.id == consent.id } }
        }
        notifyRequest?(consent.id, "A verified device wants to send files")
    }

    func dismissSaved() { lastSaved = nil; savedBatch = nil }

    func focusRequest(_ id: String) {
        if let index = incoming.firstIndex(where: { $0.id == id }) { incoming.insert(incoming.remove(at: index), at: 0) }
        if let index = comparisons.firstIndex(where: { $0.id.uuidString == id }) { comparisons.insert(comparisons.remove(at: index), at: 0) }
        if let index = legacyIncoming.firstIndex(where: { $0.id.uuidString == id }) { legacyIncoming.insert(legacyIncoming.remove(at: index), at: 0) }
    }

    func stop() {
        availability.paused = true
        UserDefaults.standard.set(true, forKey: "nearby-paused")
        suspendReceiver()
    }

    private func suspendReceiver() {
        phones.stop()
        phones.announcement = nil
        cancelOutgoing()
        activeUploader?.close()
        trustHandshake?.stop()
        if let retiring = manifestReceiver {
            receiverRetiring = true
            retiring.whenStopped { [weak self] in
                Task { @MainActor in
                    guard let self else { return }
                    self.receiverRetiring = false
                    // The bounded recovery timer restarts after quiescence; persistent bind
                    // failures must not spin through identity provisioning on the main thread.
                }
            }
            receiving = nil
            manifestReceiver = nil
        }
        legacyIncoming.forEach { $0.decision.resolve("declined") }
        incoming.forEach { $0.decision.resolve("declined") }
        comparisons.forEach { $0.decision.resolve("declined") }
        qr = nil
        receiver?.stop()
        receiver = nil
        status = "Receiving is off"
    }

    /// Called once by the app delegate; tests do not monitor or modify the live network.
    func observeAvailability() {
        guard pathMonitor == nil else { return }
        availability.paused = UserDefaults.standard.bool(forKey: "nearby-paused")
        #if os(macOS)
        let center = NSWorkspace.shared.notificationCenter
        workspaceObservers.append(center.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.availability.sleeping = true
                self?.suspendReceiver()
            }
        })
        workspaceObservers.append(center.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in
                self?.availability.sleeping = false
                self?.recoverAvailability()
            }
        })
        #endif
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else { return }
                let online = path.status == .satisfied
                guard self.availability.online != online || (online && self.receiver == nil) else { return }
                self.availability.online = online
                self.recoverAvailability()
            }
        }
        pathMonitor = monitor
        monitor.start(queue: DispatchQueue(label: "QuickDrop.network-recovery"))
        recoveryTimer = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard !Task.isCancelled else { return }
                if let self, self.availability.shouldRun, self.receiver == nil { self.startReceiver() }
            }
        }
    }

    #if os(iOS)
    func setBackground(_ background: Bool) {
        guard availability.sleeping != background else { return }
        availability.sleeping = background
        recoverAvailability()
    }
    #endif

    private func recoverAvailability() {
        networkRevision += 1
        // Recreate the listener and advertisement after interface changes. Outgoing retry is explicit.
        suspendReceiver()
        if availability.shouldRun {
            startReceiver()
            if receiver == nil { status = "Restoring availability…" }
        } else if !availability.paused {
            status = availability.sleeping ? "Receiving suspended during sleep" : "Waiting for a local network"
        }
    }

    func showReceiverQR() {
        guard let receiver else { return }
        guard let address = Self.localAddress() else {
            status = "Connect this Mac to Wi-Fi to show a pairing QR."
            return
        }

        var components = URLComponents()
        components.scheme = "quickdrop"
        components.host = "pair"
        components.queryItems = [
            URLQueryItem(name: "name", value: Host.current().localizedName ?? "Mac"),
            URLQueryItem(name: "host", value: address),
            URLQueryItem(name: "id", value: receiver.fingerprint),
        ]
        if let proof = try? trustHandshake?.routeProof(receiver.fingerprint) {
            components.queryItems?.append(URLQueryItem(name: "proof", value: proof))
        }
        guard let link = components.string else { return }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(link.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 6, y: 6))
        guard let pixels = CIContext().createCGImage(scaled, from: scaled.extent) else { return }
        #if os(iOS)
        let image = UIImage(cgImage: pixels)
        #else
        let image = NSImage(cgImage: pixels, size: NSSize(width: 208, height: 208))

        #endif
        qr = (image, link)
    }

    private static func localAddress() -> String? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let list else { return nil }
        defer { freeifaddrs(list) }
        var candidates: [(String, String)] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = list
        while let current = cursor {
            let entry = current.pointee
            cursor = entry.ifa_next
            guard let address = entry.ifa_addr, address.pointee.sa_family == AF_INET,
                  entry.ifa_flags & UInt32(IFF_UP | IFF_RUNNING) == UInt32(IFF_UP | IFF_RUNNING) else { continue }
            let name = String(cString: entry.ifa_name)
            guard name.hasPrefix("en") else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let text = String(cString: host)
            let octets = text.split(separator: ".").compactMap { Int($0) }
            guard octets.count == 4, octets[0] == 10 || octets[0] == 192 && octets[1] == 168 ||
                    octets[0] == 172 && (16...31).contains(octets[1]) ||
                    octets[0] == 169 && octets[1] == 254 else { continue }
            candidates.append((name, text))
        }
        return candidates.sorted { $0.0 < $1.0 }.first?.1
    }

    private func ask(sender: String, count: Int, code: String?, reply: @escaping (Bool) -> Void) {
        let decision = ConsentDecision()
        let request = LegacyConsent(sender: sender, count: count, code: code, decision: decision)
        legacyIncoming.append(request)
        decision.onResolve = { [weak self] in
            Task { @MainActor in self?.legacyIncoming.removeAll { $0.id == request.id } }
        }
        notifyRequest?(request.id.uuidString, "An unverified legacy sender wants to send files")
        Task {
            let timer = Task { try? await Task.sleep(for: .seconds(55)); if !Task.isCancelled { decision.resolve("expired") } }
            let result = await decision.value(); timer.cancel()
            reply(result == "accepted" && receiver != nil)
        }
    }
}
