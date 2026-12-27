import ChatCryptoCore
import Foundation
import Security

public enum KeychainStorageError: Error, Sendable, Equatable, CustomStringConvertible {
    case unhandledStatus(OSStatus)
    case unexpectedData

    public var description: String {
        switch self {
        case .unhandledStatus(let status):
            return "Keychain operation failed with OSStatus \(status)"
        case .unexpectedData:
            return "Keychain returned unexpected data format"
        }
    }
}

/// Apple Keychain-backed `KeyStore` isolated per `--profile` namespace.
/// Always uses `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (never synced to iCloud).
public final class KeychainKeyStore: KeyStore, @unchecked Sendable {
    public let service: String

    public init(service: String = "com.chatroom.app.identity") {
        self.service = service
    }

    public func loadIdentity(profile: String) throws -> IdentityKeyPair? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey(for: profile),
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainStorageError.unhandledStatus(status)
        }
        guard var data = item as? Data else {
            throw KeychainStorageError.unexpectedData
        }
        defer { Zeroize.clear(&data) }
        return try IdentityKeyPair(serializedSecretRepresentation: data)
    }

    public func saveIdentity(_ identity: IdentityKeyPair, profile: String) throws {
        var encoded = try identity.serializedSecretRepresentation()
        defer { Zeroize.clear(&encoded) }

        let account = accountKey(for: profile)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]

        SecItemDelete(baseQuery as CFDictionary)

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = encoded
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainStorageError.unhandledStatus(status)
        }
    }

    public func deleteIdentity(profile: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey(for: profile)
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStorageError.unhandledStatus(status)
        }
    }

    private func accountKey(for profile: String) -> String {
        "profile:\(profile):identity:v1"
    }
}
