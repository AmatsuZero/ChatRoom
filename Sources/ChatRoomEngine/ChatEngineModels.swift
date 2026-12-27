import ChatCryptoCore
import ChatTransport
import Foundation

public struct PeerSessionSummary: Sendable, Equatable, Identifiable {
    public var id: String { peerId }
    public let peerId: String
    public let displayName: String?
    public let route: PeerRouteKind
    public let handshakeReady: Bool
    public let trustState: PeerTrustState
    public let safetyNumber: String?
    public let safetyNumberQRPayload: String?

    public init(
        peerId: String,
        displayName: String? = nil,
        route: PeerRouteKind = .relayFallback,
        handshakeReady: Bool = false,
        trustState: PeerTrustState,
        safetyNumber: String? = nil,
        safetyNumberQRPayload: String? = nil
    ) {
        self.peerId = peerId
        self.displayName = displayName
        self.route = route
        self.handshakeReady = handshakeReady
        self.trustState = trustState
        self.safetyNumber = safetyNumber
        self.safetyNumberQRPayload = safetyNumberQRPayload
    }
}

public struct ChatMessage: Sendable, Equatable, Identifiable {
    public let id: UUID
    public let roomId: String
    public let senderPeerId: String
    public let text: String
    public let sentAt: Date
    public let expiresAt: Date?
    public let isOutgoing: Bool

    public init(
        id: UUID = UUID(),
        roomId: String,
        senderPeerId: String,
        text: String,
        sentAt: Date = Date(),
        expiresAt: Date? = nil,
        isOutgoing: Bool
    ) {
        self.id = id
        self.roomId = roomId
        self.senderPeerId = senderPeerId
        self.text = text
        self.sentAt = sentAt
        self.expiresAt = expiresAt
        self.isOutgoing = isOutgoing
    }
}

public enum SecurityAlertEvent: Sendable, Equatable {
    case keyChangedBlocked(peerId: String, expected: String, observed: String)
    case invalidHandshakeSignature(peerId: String)
    case tamperedOrInvalidMessage(peerId: String)
    case replayedMessageDropped(peerId: String, sequence: UInt64)
}

public enum ChatEngineEvent: Sendable, Equatable {
    case roomJoined(roomId: String, localPeerId: String)
    case roomLeft(roomId: String)
    case peerUpdated(PeerSessionSummary)
    case peerLeft(peerId: String)
    case messageReceived(ChatMessage)
    case messageSent(ChatMessage, recipientCount: Int, blockedPeerIds: [String])
    case securityAlert(SecurityAlertEvent)
    case sessionDestroyed
}

/// Wire container carried inside `TransportFrame(kind: .handshake)` payloads.
public enum HandshakeWireEnvelope: Codable, Sendable, Equatable {
    case initMessage(HandshakeInit)
    case responseMessage(HandshakeResponse)

    public func encodeJSON() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decodeJSON(_ data: Data) throws -> HandshakeWireEnvelope {
        try JSONDecoder().decode(HandshakeWireEnvelope.self, from: data)
    }
}

/// Encrypted control payload carried inside `EncryptedMessageFrame(payloadType: .control)`.
internal enum EncryptedControlPayload: Codable, Sendable, Equatable {
    case displayName(String)
}
