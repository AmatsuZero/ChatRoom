import Foundation

public protocol KeyStore: Sendable {
    func loadIdentity(profile: String) throws -> IdentityKeyPair?
    func saveIdentity(_ identity: IdentityKeyPair, profile: String) throws
    func deleteIdentity(profile: String) throws
}

public final class InMemoryKeyStore: KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var secretsByProfile: [String: Data] = [:]

    public init() {}

    deinit {
        lock.lock()
        defer { lock.unlock() }
        for key in Array(secretsByProfile.keys) {
            if var secret = secretsByProfile.removeValue(forKey: key) {
                Zeroize.clear(&secret)
            }
        }
    }

    public func loadIdentity(profile: String) throws -> IdentityKeyPair? {
        lock.lock()
        defer { lock.unlock() }
        guard let secret = secretsByProfile[profile] else { return nil }
        return try IdentityKeyPair(serializedSecretRepresentation: secret)
    }

    public func saveIdentity(_ identity: IdentityKeyPair, profile: String) throws {
        let encoded = try identity.serializedSecretRepresentation()
        lock.lock()
        defer { lock.unlock() }
        if var previous = secretsByProfile.removeValue(forKey: profile) {
            Zeroize.clear(&previous)
        }
        secretsByProfile[profile] = encoded
    }

    public func deleteIdentity(profile: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if var previous = secretsByProfile.removeValue(forKey: profile) {
            Zeroize.clear(&previous)
        }
    }
}
