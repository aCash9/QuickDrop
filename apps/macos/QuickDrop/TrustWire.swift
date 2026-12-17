import CryptoKit
import Foundation
import Security

enum TrustWire {
    enum Failure: Error { case invalidMessage, invalidSignature, expired, revoked, busy }

    struct Challenge {
        let transcript: Data
        let fields: [String: Any]
        let receiverKey: Data
        let receiverName: String
        let sessionId: String
    }

    static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ value: String) throws -> Data {
        guard value.range(of: "^[A-Za-z0-9_-]*$", options: .regularExpression) != nil else { throw Failure.invalidMessage }
        let standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: standard + String(repeating: "=", count: (4 - value.count % 4) % 4)),
              encode(data) == value else { throw Failure.invalidMessage }
        return data
    }

    static func canonical(_ object: [String: Any]) throws -> Data {
        guard JSONSerialization.isValidJSONObject(object) else { throw Failure.invalidMessage }
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .fragmentsAllowed, .withoutEscapingSlashes])
        guard data.allSatisfy({ $0 < 128 }),
              let text = String(data: data, encoding: .ascii),
              text.unicodeScalars.allSatisfy({ "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.,:{}[]/\"-".unicodeScalars.contains($0) }) else {
            throw Failure.invalidMessage
        }
        return data
    }

    static func parse(_ data: Data, keys: Set<String>) throws -> [String: Any] {
        guard data.count <= 4_194_304,
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(object.keys) == keys, try canonical(object) == data else { throw Failure.invalidMessage }
        return object
    }

    static func envelope(_ operation: String, payload: Data, signer: MacSigningIdentity) throws -> Data {
        try canonical(["payload": encode(payload), "signature": encode(signer.sign(operation, payload: payload))])
    }

    static func open(_ body: Data, operation: String, key: Data) throws -> Data {
        let object = try parse(body, keys: ["payload", "signature"])
        guard let encoded = object["payload"] as? String,
              let signature = object["signature"] as? String else { throw Failure.invalidMessage }
        let payload = try decode(encoded)
        guard MacSigningIdentity.verify(try decode(signature), operation: operation, payload: payload, publicKey: key) else {
            throw Failure.invalidSignature
        }
        return payload
    }

    static func random() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw TrustError.identityUnavailable }
        return encode(Data(bytes))
    }

    static func key(_ encoded: String) throws -> Data {
        let data = try decode(encoded)
        guard data.count == 65, (try? P256.Signing.PublicKey(x963Representation: data)) != nil else { throw Failure.invalidMessage }
        return data
    }

    static func name(_ encoded: String) throws -> String {
        let data = try decode(encoded)
        guard (1...128).contains(data.count), let value = String(data: data, encoding: .utf8),
              value.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else {
            throw Failure.invalidMessage
        }
        return value
    }

    static func nonce(_ encoded: String) throws {
        guard try decode(encoded).count == 32 else { throw Failure.invalidMessage }
    }

    static func hash(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func comparisonCode(_ transcript: Data) -> String {
        let digest = SHA256.hash(data: Data("QuickDrop-v2/compare\n".utf8) + transcript).prefix(16)
            .map { String(format: "%02X", $0) }.joined()
        return stride(from: 0, to: digest.count, by: 4).map {
            String(digest[digest.index(digest.startIndex, offsetBy: $0)..<digest.index(digest.startIndex, offsetBy: $0 + 4)])
        }.joined(separator: " ")
    }

    static func comparisonRequired(_ transcript: [String: Any]) -> Bool {
        (transcript["senderVerification"] as? String) == "compare" ||
            (transcript["receiverVerification"] as? String) == "compare"
    }

    static let helloKeys: Set<String> = ["senderKey", "senderName", "senderNonce", "senderVerification"]
    static let transcriptKeys: Set<String> = ["expiresIn", "receiverKey", "receiverName", "receiverNonce", "receiverVerification", "senderKey", "senderName", "senderNonce", "senderVerification", "sessionId", "tlsPin", "version"]

    static func validateChallenge(_ body: Data, senderKey: Data, senderName: String,
                                  senderNonce: String, senderVerification: String,
                                  tlsPin: String) throws -> Challenge {
        let outer = try parse(body, keys: ["payload", "signature"])
        guard let encoded = outer["payload"] as? String else { throw Failure.invalidMessage }
        let transcript = try decode(encoded)
        let fields = try parse(transcript, keys: transcriptKeys)
        guard let receiverKeyText = fields["receiverKey"] as? String,
              let receiverNameText = fields["receiverName"] as? String,
              let receiverNonce = fields["receiverNonce"] as? String,
              let receiverVerification = fields["receiverVerification"] as? String,
              let sessionId = fields["sessionId"] as? String,
              ["known", "compare"].contains(receiverVerification),
              fields["senderKey"] as? String == encode(senderKey),
              fields["senderName"] as? String == encode(Data(senderName.utf8)),
              fields["senderNonce"] as? String == senderNonce,
              fields["senderVerification"] as? String == senderVerification,
              fields["tlsPin"] as? String == tlsPin,
              fields["version"] as? Int == 2, fields["expiresIn"] as? Int == 60 else {
            throw Failure.invalidMessage
        }
        try nonce(receiverNonce)
        try nonce(sessionId)
        let receiverKey = try key(receiverKeyText)
        guard receiverKey != senderKey else { throw Failure.invalidMessage }
        let receiverName = try name(receiverNameText)
        _ = try open(body, operation: "challenge", key: receiverKey)
        return Challenge(transcript: transcript, fields: fields, receiverKey: receiverKey,
                         receiverName: receiverName, sessionId: sessionId)
    }

    static func validateAuthenticated(_ body: Data, challenge: Challenge) throws {
        let payload = try open(body, operation: "authenticated", key: challenge.receiverKey)
        let fields = try parse(payload, keys: ["sessionId", "transcriptHash"])
        guard fields["sessionId"] as? String == challenge.sessionId,
              fields["transcriptHash"] as? String == hash(challenge.transcript) else {
            throw Failure.invalidMessage
        }
    }
}
