import CryptoKit
import Foundation
import Security

struct TrustedDevice: Codable, Equatable, Identifiable {
    let deviceId: String
    let publicKey: Data
    var verifiedName: String
    var localAlias: String?
    let verifiedAt: Date

    var id: String { deviceId }
    var displayName: String { localAlias ?? verifiedName }
}

/// v2 identity is separate from the legacy TLS PKCS#12 identity.
final class MacSigningIdentity {
    private let key: P256.Signing.PrivateKey
    #if QUICKDROP_COMMUNITY
    private static let service = "com.akash.quickdrop.community.v2-signing"
    #else
    private static let service = "com.akash.quickdrop.v2-signing"
    #endif
    private static let account = "device-identity"

    init(testKey: P256.Signing.PrivateKey) { key = testKey }

    #if os(macOS)
    typealias Keychain = SecKeychain
    #else
    typealias Keychain = Never
    #endif
    init(service: String = MacSigningIdentity.service, keychain: Keychain? = nil) throws {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: service,
                                    kSecAttrAccount as String: Self.account,
                                    kSecReturnData as String: true,
                                    kSecMatchLimit as String: kSecMatchLimitOne]
        #if QUICKDROP_COMMUNITY
        query[kSecUseDataProtectionKeychain as String] = false
        #else
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        #if os(macOS)
        if let keychain { query[kSecUseKeychain as String] = keychain }
        #endif
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let data = result as? Data else { throw TrustError.identityUnavailable }
            key = try P256.Signing.PrivateKey(rawRepresentation: data)
        } else if status == errSecItemNotFound {
            let created = P256.Signing.PrivateKey()
            var attributes = query
            attributes.removeValue(forKey: kSecReturnData as String)
            attributes.removeValue(forKey: kSecMatchLimit as String)
            attributes[kSecValueData as String] = created.rawRepresentation
            #if !QUICKDROP_COMMUNITY
            attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            #endif
            let added = SecItemAdd(attributes as CFDictionary, nil)
            guard added == errSecSuccess else { throw TrustError.keychain(added) }
            key = created
        } else {
            throw TrustError.keychain(status)
        }
    }

    var publicKey: Data { key.publicKey.x963Representation }
    var deviceId: String { Self.deviceId(for: publicKey) }

    func sign(_ operation: String, payload: Data) throws -> Data {
        try key.signature(for: Data("QuickDrop-v2/\(operation)\n".utf8) + payload).derRepresentation
    }

    static func verify(_ signature: Data, operation: String, payload: Data, publicKey: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
        return key.isValidSignature(signature, for: Data("QuickDrop-v2/\(operation)\n".utf8) + payload)
    }

    static func deviceId(for publicKey: Data) -> String {
        SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined()
    }
}

enum TrustError: Error {
    case identityUnavailable
    case keychain(OSStatus)
    case invalidKey
    case identityChanged
}

/// Records contain public identity only. Legacy v1 certificate pins are never imported.
final class MacTrustStore {
    private let defaults: UserDefaults
    private let lock = NSRecursiveLock()
    private let storageKey = "trusted-v2-devices"
    private let pinKey = "trusted-v2-pins"
    private var savedDevices: [TrustedDevice]
    private var savedRevision: UInt64 = 0
    var devices: [TrustedDevice] { lock.withLock { savedDevices } }
    var revision: UInt64 { lock.withLock { savedRevision } }
    var onForget: ((Set<String>) -> Void)?
    var onVerify: (() -> Void)?

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        savedDevices = defaults.data(forKey: storageKey)
            .flatMap { try? JSONDecoder().decode([TrustedDevice].self, from: $0) } ?? []
        savedDevices.removeAll { (try? P256.Signing.PublicKey(x963Representation: $0.publicKey)) == nil ||
            MacSigningIdentity.deviceId(for: $0.publicKey) != $0.deviceId }
    }

    func contains(_ publicKey: Data) -> Bool {
        let id = MacSigningIdentity.deviceId(for: publicKey)
        return lock.withLock { savedDevices.contains { $0.deviceId == id && $0.publicKey == publicKey } }
    }

    func key(forTLSPin pin: String) -> Data? {
        let bindings = defaults.dictionary(forKey: pinKey) as? [String: String] ?? [:]
        guard let id = bindings[pin] else { return nil }
        return lock.withLock { savedDevices.first { $0.deviceId == id }?.publicKey }
    }

    func bind(_ publicKey: Data, toTLSPin pin: String) {
        guard contains(publicKey) else { return }
        lock.withLock {
            var bindings = defaults.dictionary(forKey: pinKey) as? [String: String] ?? [:]
            bindings[pin] = MacSigningIdentity.deviceId(for: publicKey)
            defaults.set(bindings, forKey: pinKey)
        }
    }

    func verify(publicKey: Data, name: String, at date: Date = Date()) throws {
        guard (try? P256.Signing.PublicKey(x963Representation: publicKey)) != nil else { throw TrustError.invalidKey }
        let id = MacSigningIdentity.deviceId(for: publicKey)
        try lock.withLock {
            if let index = savedDevices.firstIndex(where: { $0.deviceId == id }) {
                guard savedDevices[index].publicKey == publicKey else { throw TrustError.identityChanged }
                savedDevices[index].verifiedName = name
            } else {
                savedDevices.append(TrustedDevice(deviceId: id, publicKey: publicKey,
                                                  verifiedName: name, localAlias: nil, verifiedAt: date))
            }
            savedRevision &+= 1
            persist()
        }
        onVerify?()
    }

    func forget(_ ids: Set<String>) {
        lock.withLock {
            savedRevision &+= 1
            savedDevices.removeAll { ids.contains($0.deviceId) }
            var bindings = defaults.dictionary(forKey: pinKey) as? [String: String] ?? [:]
            bindings = bindings.filter { !ids.contains($0.value) }
            defaults.set(bindings, forKey: pinKey)
            persist()
        }
        onForget?(ids)
    }

    func forgetAll() { forget(Set(devices.map(\.deviceId))) }

    private func persist() {
        defaults.set(try? JSONEncoder().encode(savedDevices), forKey: storageKey)
    }
}
