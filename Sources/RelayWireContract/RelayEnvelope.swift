import Foundation

public enum RelayEnvelopeType: String, Codable, Sendable, Equatable {
    case join
    case leave
    case peerList = "peer_list"
    case relayFrame = "relay_frame"
    case error
    case adminConfig = "admin_config"
    case snoopEvent = "snoop_event"
}

public enum RelayFrameKind: String, Codable, Sendable, Equatable {
    case handshake
    case chat
    case control
    case callSignal
}

public enum RelayErrorCode: String, Codable, Sendable, Equatable {
    case roomFull = "room_full"
    case invalidEnvelope = "invalid_envelope"
    case peerNotFound = "peer_not_found"
    case frameTooLarge = "frame_too_large"
    case adminUnauthorized = "admin_unauthorized"
    case unsupportedVersion = "unsupported_version"
}

public struct AdversarialConfig: Codable, Sendable, Equatable {
    public var snoopEnabled: Bool
    public var mitmKeySubstitutionEnabled: Bool
    public var tamperNextChatFrame: Bool
    public var replayLastChatFrame: Bool

    public init(
        snoopEnabled: Bool = false,
        mitmKeySubstitutionEnabled: Bool = false,
        tamperNextChatFrame: Bool = false,
        replayLastChatFrame: Bool = false
    ) {
        self.snoopEnabled = snoopEnabled
        self.mitmKeySubstitutionEnabled = mitmKeySubstitutionEnabled
        self.tamperNextChatFrame = tamperNextChatFrame
        self.replayLastChatFrame = replayLastChatFrame
    }
}

public struct SnoopAuditRecord: Codable, Sendable, Equatable, Identifiable {
    public let id: UUID
    public let tsMs: Int64
    public let roomId: String
    public let fromPeerId: String
    public let toPeerId: String?
    public let frameKind: RelayFrameKind
    public let payloadByteCount: Int
    public let payloadPreviewBase64: String
    public let utf8DecodeAttempt: String

    public init(
        id: UUID = UUID(),
        tsMs: Int64,
        roomId: String,
        fromPeerId: String,
        toPeerId: String?,
        frameKind: RelayFrameKind,
        payloadByteCount: Int,
        payloadPreviewBase64: String,
        utf8DecodeAttempt: String
    ) {
        self.id = id
        self.tsMs = tsMs
        self.roomId = roomId
        self.fromPeerId = fromPeerId
        self.toPeerId = toPeerId
        self.frameKind = frameKind
        self.payloadByteCount = payloadByteCount
        self.payloadPreviewBase64 = payloadPreviewBase64
        self.utf8DecodeAttempt = utf8DecodeAttempt
    }
}

public struct RelayEnvelope: Codable, Sendable, Equatable {
    public static let currentVersion: Int = 1
    public static let maxFrameBytes: Int = 65_536

    public let v: Int
    public let type: RelayEnvelopeType
    public let roomId: String
    public let fromPeerId: String
    public let toPeerId: String?
    public let frameKind: RelayFrameKind?
    public let payloadBase64: String?
    public let tsMs: Int64
    public let peers: [String]?
    public let errorCode: String?
    public let adminConfig: AdversarialConfig?
    public let snoopRecord: SnoopAuditRecord?

    public init(
        v: Int = RelayEnvelope.currentVersion,
        type: RelayEnvelopeType,
        roomId: String,
        fromPeerId: String,
        toPeerId: String? = nil,
        frameKind: RelayFrameKind? = nil,
        payloadBase64: String? = nil,
        tsMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        peers: [String]? = nil,
        errorCode: String? = nil,
        adminConfig: AdversarialConfig? = nil,
        snoopRecord: SnoopAuditRecord? = nil
    ) {
        self.v = v
        self.type = type
        self.roomId = roomId
        self.fromPeerId = fromPeerId
        self.toPeerId = toPeerId
        self.frameKind = frameKind
        self.payloadBase64 = payloadBase64
        self.tsMs = tsMs
        self.peers = peers
        self.errorCode = errorCode
        self.adminConfig = adminConfig
        self.snoopRecord = snoopRecord
    }

    public func encodedJSON() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decodeJSON(_ data: Data) throws -> RelayEnvelope {
        try JSONDecoder().decode(RelayEnvelope.self, from: data)
    }
}
