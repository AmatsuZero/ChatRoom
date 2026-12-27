import ChatCryptoCore
import Foundation
import Security

/// Apple Keychain-backed `TrustStore` for pinning verified peer public-key fingerprints per profile.
/// Uses `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (never synced to iCloud).
public final class KeychainTrustStore: TrustStore, @unchecked Sendable {
    private struct StoredPin: Codable {
        let fingerprint: String
        let verifiedAt: Date
    }

    public let service: String

    public init(service: String = "com.chatroom.app.trustpins") {
        self.service = service
    }

    public func trustState(
        for peerId: String,
        observedPublicKey: IdentityPublicKey,
        profile: String
    ) throws -> PeerTrustState {
        let observed = observedPublicKey.fingerprint
        guard let stored = try loadPin(peerId: peerId, profile: profile) else {
            return .unverified(fingerprint: observed)
        }
        if stored.fingerprint == observed {
            return .verified(fingerprint: observed, verifiedAt: stored.verifiedAt)
        }
        return .keyChanged(expectedFingerprint: stored.fingerprint, observedFingerprint: observed)
    }

    public func pinVerifiedPeer(
        _ peerId: String,
        publicKey: IdentityPublicKey,
        profile: String
    ) throws {
        let record = StoredPin(fingerprint: publicKey.fingerprint, verifiedAt: Date())
        let data = try JSONEncoder().encode(record)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey(peerId: peerId, profile: profile)
        ]

        SecItemDelete(baseQuery as CFDictionary)

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainStorageError.unhandledStatus(status)
        }
    }

    public func removePin(for peerId: String, profile: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey(peerId: peerId, profile: profile)
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStorageError.unhandledStatus(status)
        }
    }

    private func loadPin(peerId: String, profile: String) throws -> StoredPin? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: accountKey(peerId: peerId, profile: profile),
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
        guard let data = item as? Data else {
            throw KeychainStorageError.unexpectedData
        }
        return try JSONDecoder().decode(StoredPin.self, from: data)
    }

    private func accountKey(peerId: String, profile: String) -> String {
        "profile:\(profile):peer:\(peerId):v1"
    }
}
