import Foundation

public enum PeerTrustState: Sendable, Equatable {
    case unverified(fingerprint: String)
    case verified(fingerprint: String, verifiedAt: Date)
    case keyChanged(expectedFingerprint: String, observedFingerprint: String)
}

public protocol TrustStore: Sendable {
    func trustState(
        for peerId: String,
        observedPublicKey: IdentityPublicKey,
        profile: String
    ) throws -> PeerTrustState

    func pinVerifiedPeer(
        _ peerId: String,
        publicKey: IdentityPublicKey,
        profile: String
    ) throws

    func removePin(for peerId: String, profile: String) throws
}

public final class InMemoryTrustStore: TrustStore, @unchecked Sendable {
    private struct PinRecord {
        let fingerprint: String
        let verifiedAt: Date
    }

    private let lock = NSLock()
    private var pins: [String: [String: PinRecord]] = [:]

    public init() {}

    public func trustState(
        for peerId: String,
        observedPublicKey: IdentityPublicKey,
        profile: String
    ) throws -> PeerTrustState {
        let observed = observedPublicKey.fingerprint
        lock.lock()
        defer { lock.unlock() }
        guard let record = pins[profile]?[peerId] else {
            return .unverified(fingerprint: observed)
        }
        if record.fingerprint == observed {
            return .verified(fingerprint: observed, verifiedAt: record.verifiedAt)
        }
        return .keyChanged(expectedFingerprint: record.fingerprint, observedFingerprint: observed)
    }

    public func pinVerifiedPeer(
        _ peerId: String,
        publicKey: IdentityPublicKey,
        profile: String
    ) throws {
        let record = PinRecord(fingerprint: publicKey.fingerprint, verifiedAt: Date())
        lock.lock()
        defer { lock.unlock() }
        var profilePins = pins[profile] ?? [:]
        profilePins[peerId] = record
        pins[profile] = profilePins
    }

    public func removePin(for peerId: String, profile: String) throws {
        lock.lock()
        defer { lock.unlock() }
        pins[profile]?[peerId] = nil
    }
}
