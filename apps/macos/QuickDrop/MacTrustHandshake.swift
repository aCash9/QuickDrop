import Foundation

final class MacTrustHandshake {
    struct Pending {
        let transcript: Data
        let peerKey: Data
        let peerName: String
        let deadline: TimeInterval
        let generation: UInt64
        let trustRevision: UInt64
        let confirmation: Approval?
        let knownOnly: Bool
    }

    private let identity: MacSigningIdentity
    func routeProof(_ pin: String) throws -> String {
        TrustWire.encode(try identity.sign("route", payload: Data(pin.utf8)))
    }
    private let store: MacTrustStore
    private let lock = NSLock()
    private var pending: [String: Pending] = [:]
    struct Session {
        let id: String
        let peerId: String
        let peerKey: Data
        let peerName: String
        let deadline: TimeInterval
        let clipboardOnly: Bool
        var clipboardSequence = 0
    }
    private var active: [String: Session] = [:]
    private var generation: UInt64 = 0
    private let clock: () -> TimeInterval

    init(identity: MacSigningIdentity, store: MacTrustStore,
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }) {
        self.identity = identity
        self.store = store
        self.clock = clock
    }

    func hello(_ body: Data, tlsPin: String, receiverName: String, knownOnly: Bool = false,
               present: (String, String, @escaping (Bool) -> Void) -> Void) throws -> Data {
        let message = try TrustWire.parse(body, keys: TrustWire.helloKeys)
        guard let encodedKey = message["senderKey"] as? String,
              let encodedName = message["senderName"] as? String,
              let senderNonce = message["senderNonce"] as? String,
              let senderVerification = message["senderVerification"] as? String,
              ["known", "compare"].contains(senderVerification),
              tlsPin.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw TrustWire.Failure.invalidMessage
        }
        let peerKey = try TrustWire.key(encodedKey)
        let peerName = try TrustWire.name(encodedName)
        try TrustWire.nonce(senderNonce)
        guard peerKey != identity.publicKey else { throw TrustWire.Failure.invalidMessage }
        let receiverName = String(receiverName.prefix(128))
        guard (1...128).contains(Data(receiverName.utf8).count),
              receiverName.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else {
            throw TrustWire.Failure.invalidMessage
        }
        lock.lock()
        defer { lock.unlock() }
        let now = clock()
        pending = pending.filter { $0.value.deadline > now }
        let peerId = MacSigningIdentity.deviceId(for: peerKey)
        guard !knownOnly || (senderVerification == "known" && store.contains(peerKey)) else {
            throw TrustWire.Failure.revoked
        }
        active = active.filter { $0.value.deadline > now }
        if let previous = pending.first(where: { MacSigningIdentity.deviceId(for: $0.value.peerKey) == peerId }) {
            let oldFields = try TrustWire.parse(previous.value.transcript, keys: TrustWire.transcriptKeys)
            guard oldFields["senderVerification"] as? String == "known",
                  senderVerification == "compare",
                  oldFields["senderNonce"] as? String != senderNonce,
                  oldFields["tlsPin"] as? String == tlsPin else {
                throw TrustWire.Failure.busy
            }
            previous.value.confirmation?.resolve(false)
            pending.removeValue(forKey: previous.key)
        }
        guard pending.count < 8 else { throw TrustWire.Failure.busy }
        let sessionId = try TrustWire.random()
        let transcript = try TrustWire.canonical([
            "expiresIn": 60, "receiverKey": TrustWire.encode(identity.publicKey),
            "receiverName": TrustWire.encode(Data(receiverName.utf8)),
            "receiverNonce": try TrustWire.random(),
            "receiverVerification": store.contains(peerKey) ? "known" : "compare",
            "senderKey": encodedKey, "senderName": encodedName,
            "senderNonce": senderNonce, "senderVerification": senderVerification,
            "sessionId": sessionId, "tlsPin": tlsPin, "version": 2])
        let confirmation = TrustWire.comparisonRequired(try TrustWire.parse(transcript, keys: TrustWire.transcriptKeys))
            ? Approval() : nil
        pending[sessionId] = Pending(transcript: transcript, peerKey: peerKey, peerName: peerName,
                                     deadline: now + 60, generation: generation,
                                     trustRevision: store.revision, confirmation: confirmation, knownOnly: knownOnly)
        if let confirmation {
            present(peerName, TrustWire.comparisonCode(transcript)) { confirmation.resolve($0) }
        }
        return try TrustWire.envelope("challenge", payload: transcript, signer: identity)
    }

    func authenticate(_ body: Data) throws -> Data {
        let outer = try TrustWire.parse(body, keys: ["payload", "signature"])
        guard let encoded = outer["payload"] as? String else { throw TrustWire.Failure.invalidMessage }
        let transcript = try TrustWire.decode(encoded)
        let fields = try TrustWire.parse(transcript, keys: TrustWire.transcriptKeys)
        guard let sessionId = fields["sessionId"] as? String else { throw TrustWire.Failure.invalidMessage }
        lock.lock()
        let item = pending.removeValue(forKey: sessionId)
        let currentGeneration = generation
        lock.unlock()
        guard let item, item.generation == currentGeneration, item.trustRevision == store.revision,
              item.deadline > clock(), item.transcript == transcript else {
            throw TrustWire.Failure.expired
        }
        _ = try TrustWire.open(body, operation: "authenticate", key: item.peerKey)
        if let confirmation = item.confirmation {
            guard confirmation.wait(timeout: .now() + .seconds(max(0, Int(item.deadline - clock())))) else {
                throw TrustWire.Failure.revoked
            }
        }
        lock.lock()
        defer { lock.unlock() }
        guard item.generation == generation, item.trustRevision == store.revision,
              item.deadline > clock() else { throw TrustWire.Failure.revoked }
        if item.knownOnly {
            guard store.contains(item.peerKey) else { throw TrustWire.Failure.revoked }
        } else {
            try store.verify(publicKey: item.peerKey, name: item.peerName)
        }
        let peerId = MacSigningIdentity.deviceId(for: item.peerKey)
        if item.knownOnly { active = active.filter { !$0.value.clipboardOnly || $0.value.peerId != peerId } }
        active[sessionId] = Session(id: sessionId, peerId: peerId, peerKey: item.peerKey,
            peerName: item.peerName, deadline: item.deadline + 840, clipboardOnly: item.knownOnly)
        let reply = try TrustWire.canonical(["sessionId": sessionId, "transcriptHash": TrustWire.hash(transcript)])
        return try TrustWire.envelope("authenticated", payload: reply, signer: identity)
    }

    func forget(_ ids: Set<String>) {
        lock.lock()
        generation &+= 1
        pending = pending.filter { !ids.contains(MacSigningIdentity.deviceId(for: $0.value.peerKey)) }
        active = active.filter { !ids.contains($0.value.peerId) }
        lock.unlock()
    }

    /// Publication and revocation have a single ordering point.
    func withSession<T>(_ id: String, _ action: () throws -> T) throws -> T {
        try lock.withLock {
            guard let session = active[id], session.deadline > clock(), store.contains(session.peerKey) else { throw TrustWire.Failure.revoked }
            return try action()
        }
    }

    func withClipboardSession<T>(_ id: String, sequence: Int, _ action: () throws -> T) throws -> T {
        try withSession(id) {
            guard let session = active[id], session.clipboardOnly, sequence > session.clipboardSequence else {
                throw TrustWire.Failure.revoked
            }
            active[id]?.clipboardSequence = sequence
            return try action()
        }
    }

    func session(_ id: String) -> Session? {
        lock.withLock {
            guard let session = active[id], session.deadline > clock(), store.contains(session.peerKey) else { return nil }
            return session
        }
    }

    func isAuthenticated(sessionId: String, peerKey: Data) -> Bool {
        lock.withLock {
            guard let session = active[sessionId], session.deadline > clock() else { return false }
            return session.peerId == MacSigningIdentity.deviceId(for: peerKey) && store.contains(peerKey)
        }
    }

    func stop() {
        lock.lock()
        generation &+= 1
        pending.removeAll()
        active.removeAll()
        lock.unlock()
    }
}
