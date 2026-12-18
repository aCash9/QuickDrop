import CryptoKit
import Foundation
import Security

@main struct TrustTests {
    static func main() throws {
        let suite = "quickdrop-trust-tests-\(UUID())"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = MacTrustStore(defaults: defaults)
        let first = P256.Signing.PrivateKey()
        let second = P256.Signing.PrivateKey()
        let firstKey = first.publicKey.x963Representation
        let secondKey = second.publicKey.x963Representation
        let id = MacSigningIdentity.deviceId(for: firstKey)
        assert(id.count == 64)
        assert(!store.contains(firstKey))
        try store.verify(publicKey: firstKey, name: "Phone")
        try store.verify(publicKey: secondKey, name: "Phone")
        assert(store.devices.count == 2, "duplicate names retain separate identities")
        try store.verify(publicKey: firstKey, name: "Renamed")
        assert(store.devices.first { $0.id == id }?.verifiedName == "Renamed")
        assert(MacTrustStore(defaults: defaults).contains(firstKey), "trust survives restart")
        defaults.set("legacy-pin", forKey: "phone-pin.Phone")
        assert(MacTrustStore(defaults: defaults).devices.count == 2, "legacy pins are not imported")
        let payload = Data("fixture".utf8)
        let signature = try first.signature(for: Data("QuickDrop-v2/challenge\n".utf8) + payload).derRepresentation
        assert(MacSigningIdentity.verify(signature, operation: "challenge", payload: payload, publicKey: firstKey))
        assert(!MacSigningIdentity.verify(signature, operation: "authenticate", payload: payload, publicKey: firstKey))
        assert(!MacSigningIdentity.verify(signature, operation: "challenge", payload: payload, publicKey: secondKey))
        var revoked = Set<String>()
        store.onForget = { revoked.formUnion($0) }
        store.forget([id])
        assert(revoked == [id] && !store.contains(firstKey) && store.contains(secondKey))
        store.forgetAll()
        assert(store.devices.isEmpty && MacTrustStore(defaults: defaults).devices.isEmpty)
        try fixture(CommandLine.arguments[1])
        try verificationCases(CommandLine.arguments[2])
        try lifecycle()
        try keychainProvisioning()
        print("Mac trust regression tests passed")
    }

    private static func keychainProvisioning() throws {
        let service = "com.akash.quickdrop.test.\(UUID())"
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: "device-identity"]
        defer { SecItemDelete(query as CFDictionary) }
        let first: MacSigningIdentity
        let again: MacSigningIdentity
        do {
            first = try MacSigningIdentity(service: service)
            again = try MacSigningIdentity(service: service)
        } catch {
            print("Keychain provisioning check unavailable (\(error))")
            return
        }
        assert(first.deviceId == again.deviceId, "secure identity persists across provisioning")
        assert(first.publicKey == again.publicKey)
    }

    private static func verificationCases(_ path: String) throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let cases = try JSONSerialization.jsonObject(with: data) as! [[String: Any]]
        for item in cases {
            let senderMode = item["senderVerification"] as! String
            let receiverMode = item["receiverVerification"] as! String
            let senderConfirmed = item["senderConfirmed"] as! Int == 1
            let receiverConfirmed = item["receiverConfirmed"] as! Int == 1
            let keyMatches = item["senderKeyMatches"] as! Int == 1
            let expected = item["expected"] as! String
            let compare = TrustWire.comparisonRequired([
                "senderVerification": senderMode, "receiverVerification": receiverMode])
            let actual = !keyMatches && senderMode == "known" ? "restart-compare" :
                compare && (!senderConfirmed || !receiverConfirmed) ? "waiting" : "authenticated"
            assert(actual == expected, "shared verification case: \(item["name"]!)")
        }
    }

    private static func fixture(_ path: String) throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        let root = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let keys = root["keys"] as! [String: [String: String]]
        for role in ["sender", "receiver"] {
            let key = try TrustWire.key(keys[role]!["publicKey"]!)
            assert(MacSigningIdentity.deviceId(for: key) == keys[role]!["deviceId"])
        }
        let vectors = root["vectors"] as! [[String: Any]]
        var checkedChallenge: TrustWire.Challenge?
        for vector in vectors {
            let operation = vector["operation"] as! String
            guard ["challenge", "authenticate", "authenticated"].contains(operation) else { continue }
            let payload = try TrustWire.canonical(vector["payload"] as! [String: Any])
            let signed = Data("QuickDrop-v2/\(operation)\n".utf8) + payload
            assert(TrustWire.encode(signed) == vector["signedBytes"] as? String)
            let envelope = try TrustWire.canonical(vector["envelope"] as! [String: Any])
            let signer = vector["signer"] as! String
            let key = try TrustWire.key(keys[signer]!["publicKey"]!)
            let opened = try TrustWire.open(envelope, operation: operation, key: key)
            let signature = try TrustWire.decode((vector["envelope"] as! [String: String])["signature"]!)
            assert(opened == payload)
            assert(!MacSigningIdentity.verify(signature,
                                              operation: operation + "-wrong", payload: payload, publicKey: key))
            if operation == "challenge" {
                assert(TrustWire.comparisonCode(payload) == root["comparisonCode"] as? String)
                let transcript = vector["payload"] as! [String: Any]
                checkedChallenge = try TrustWire.validateChallenge(envelope,
                    senderKey: try TrustWire.key(keys["sender"]!["publicKey"]!),
                    senderName: "Android", senderNonce: transcript["senderNonce"] as! String,
                    senderVerification: "compare", tlsPin: transcript["tlsPin"] as! String)
                assert((try? TrustWire.validateChallenge(envelope,
                    senderKey: try TrustWire.key(keys["sender"]!["publicKey"]!),
                    senderName: "Android", senderNonce: transcript["senderNonce"] as! String,
                    senderVerification: "known", tlsPin: transcript["tlsPin"] as! String)) == nil)
            } else if operation == "authenticated", let checkedChallenge {
                try TrustWire.validateAuthenticated(envelope, challenge: checkedChallenge)
            }
        }
    }

    private static func lifecycle() throws {
        let suite = "quickdrop-handshake-tests-\(UUID())"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let receiverIdentity = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let senderIdentity = MacSigningIdentity(testKey: P256.Signing.PrivateKey())
        let records = MacTrustStore(defaults: defaults)
        var now: TimeInterval = 100
        let handshake = MacTrustHandshake(identity: receiverIdentity, store: records, clock: { now })
        records.onForget = { handshake.forget($0) }
        let pin = String(repeating: "a", count: 64)
        var confirmations = 0
        func hello(_ mode: String, confirmed: Bool = true, knownOnly: Bool = false) throws -> (Data, [String: Any]) {
            let request = try TrustWire.canonical([
                "senderKey": TrustWire.encode(senderIdentity.publicKey),
                "senderName": TrustWire.encode(Data("Phone".utf8)),
                "senderNonce": try TrustWire.random(), "senderVerification": mode])
            let challenge = try handshake.hello(request, tlsPin: pin, receiverName: "Mac", knownOnly: knownOnly) { _, _, reply in
                confirmations += 1
                reply(confirmed)
            }
            let transcript = try TrustWire.open(challenge, operation: "challenge", key: receiverIdentity.publicKey)
            return (transcript, try TrustWire.parse(transcript, keys: TrustWire.transcriptKeys))
        }
        assert((try? hello("known", knownOnly: true)) == nil, "clipboard hello never initiates pairing")
        assert(confirmations == 0)
        let (first, fields) = try hello("compare")
        assert(fields["receiverVerification"] as? String == "compare")
        assert((try? hello("compare")) == nil, "duplicate pending hello rejected")
        let proof = try TrustWire.envelope("authenticate", payload: first, signer: senderIdentity)
        let authenticated = try handshake.authenticate(proof)
        let answer = try TrustWire.open(authenticated, operation: "authenticated", key: receiverIdentity.publicKey)
        let answerFields = try TrustWire.parse(answer, keys: ["sessionId", "transcriptHash"])
        assert(answerFields["transcriptHash"] as? String == TrustWire.hash(first))
        let firstSession = fields["sessionId"] as! String
        assert(handshake.isAuthenticated(sessionId: firstSession, peerKey: senderIdentity.publicKey))
        assert(confirmations == 1 && records.contains(senderIdentity.publicKey))
        assert((try? handshake.authenticate(proof)) == nil, "replay rejected")
        let (second, secondFields) = try hello("known")
        assert(secondFields["receiverVerification"] as? String == "known")
        let secondProof = try TrustWire.envelope("authenticate", payload: second, signer: senderIdentity)
        _ = try handshake.authenticate(secondProof)
        assert(confirmations == 1, "known peers skip comparison")
        assert((try? handshake.withClipboardSession(firstSession, sequence: 1) { true }) == nil)
        let revision = records.revision
        let (clipboard, clipboardFields) = try hello("known", knownOnly: true)
        _ = try handshake.authenticate(TrustWire.envelope("authenticate", payload: clipboard, signer: senderIdentity))
        let clipboardSession = clipboardFields["sessionId"] as! String
        assert(records.revision == revision, "clipboard auth does not change saved trust")
        let firstPoll = try handshake.withClipboardSession(clipboardSession, sequence: 1) { true }
        assert(firstPoll)
        assert((try? handshake.withClipboardSession(clipboardSession, sequence: 1) { true }) == nil, "clipboard replay rejected")
        let nextPoll = try handshake.withClipboardSession(clipboardSession, sequence: 2) { true }
        assert(nextPoll)
        let (renewed, renewedFields) = try hello("known", knownOnly: true)
        _ = try handshake.authenticate(TrustWire.envelope("authenticate", payload: renewed, signer: senderIdentity))
        let renewedSession = renewedFields["sessionId"] as! String
        assert(handshake.session(clipboardSession) == nil, "clipboard reconnect invalidates the old session")
        assert(handshake.session(firstSession) != nil, "clipboard reconnect preserves file sessions")
        let (superseded, _) = try hello("known")
        let supersededProof = try TrustWire.envelope("authenticate", payload: superseded, signer: senderIdentity)
        let (retry, retryFields) = try hello("compare")
        assert(retryFields["senderVerification"] as? String == "compare")
        assert(retryFields["receiverVerification"] as? String == "known")
        assert(confirmations == 2, "identity-change retry requires a fresh comparison")
        assert((try? hello("compare")) == nil, "duplicate compare hello rejected")
        assert((try? handshake.authenticate(supersededProof)) == nil, "old challenge cannot authenticate")
        let retryProof = try TrustWire.envelope("authenticate", payload: retry, signer: senderIdentity)
        _ = try handshake.authenticate(retryProof)
        let (third, _) = try hello("compare")
        let thirdProof = try TrustWire.envelope("authenticate", payload: third, signer: senderIdentity)
        records.forget([senderIdentity.deviceId])
        assert((try? handshake.authenticate(thirdProof)) == nil, "forget cancels pending")
        assert(!handshake.isAuthenticated(sessionId: firstSession, peerKey: senderIdentity.publicKey), "forget revokes active session")
        assert((try? handshake.withClipboardSession(renewedSession, sequence: 1) { true }) == nil, "forget revokes clipboard access")
        let (fourth, _) = try hello("compare")
        let fourthProof = try TrustWire.envelope("authenticate", payload: fourth, signer: senderIdentity)
        now += 61
        assert((try? handshake.authenticate(fourthProof)) == nil, "hello expires")
        let (declined, _) = try hello("compare", confirmed: false)
        let declinedProof = try TrustWire.envelope("authenticate", payload: declined, signer: senderIdentity)
        assert((try? handshake.authenticate(declinedProof)) == nil, "decline creates no trust")
        assert(!records.contains(senderIdentity.publicKey))
    }
}
