import Foundation

public struct ChatRoomConfig: Sendable, Equatable {
    public let profile: String
    public let relayURL: URL?
    public let enableLanDirect: Bool
    public let ephemeralTTLSeconds: TimeInterval?

    public init(
        profile: String = "default",
        relayURL: URL? = nil,
        enableLanDirect: Bool = true,
        ephemeralTTLSeconds: TimeInterval? = nil
    ) {
        self.profile = profile
        self.relayURL = relayURL
        self.enableLanDirect = enableLanDirect
        self.ephemeralTTLSeconds = ephemeralTTLSeconds
    }
}

public enum ChatEngineError: Error, Sendable, Equatable, CustomStringConvertible {
    case notInRoom
    case alreadyInRoom
    case peerNotFound(String)
    case peerNotReady(String)
    case peerKeyNotChanged(String)
    case emptyMessage

    public var description: String {
        switch self {
        case .notInRoom:
            return "Engine is not currently joined to a room"
        case .alreadyInRoom:
            return "Engine is already joined to a room"
        case .peerNotFound(let peerId):
            return "Peer not found in active room: \(peerId)"
        case .peerNotReady(let peerId):
            return "Peer handshake is not yet established: \(peerId)"
        case .peerKeyNotChanged(let peerId):
            return "Peer is not in a key-changed blocked state: \(peerId)"
        case .emptyMessage:
            return "Cannot send an empty message"
        }
    }
}
