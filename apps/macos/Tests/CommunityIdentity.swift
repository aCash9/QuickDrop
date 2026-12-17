import Foundation
import Security

@main
struct CommunityIdentity {
    static func main() throws {
        let service = "com.akash.quickdrop.community.test." + CommandLine.arguments[1]
        if CommandLine.arguments.last == "cleanup" {
            let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service, kSecAttrAccount as String: "device-identity",
                kSecUseDataProtectionKeychain as String: false]
            precondition(SecItemDelete(query as CFDictionary) == errSecSuccess)
            return
        }
        print(try MacSigningIdentity(service: service).deviceId)
    }
}
