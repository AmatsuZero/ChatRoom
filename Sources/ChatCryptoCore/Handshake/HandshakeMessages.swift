import Foundation

public struct HandshakeInit: Codable, Sendable, Equatable {
    public static let signatureDomain = "ChatRoom-v1-hs-init"

    public let version: UInt8
    public let roomId: String
    public let senderPeerId: String
    public let senderIdentityPublicKey: IdentityPublicKey
    public let ephemeralXWingPublicKey: Data
    public let nonce: Data
    public let signature: HybridSignature

    public init(
        version: UInt8 = ChatCryptoCoreModule.protocolVersion,
        roomId: String,
        senderPeerId: String,
        senderIdentityPublicKey: IdentityPublicKey,
        ephemeralXWingPublicKey: Data,
        nonce: Data,
        signature: HybridSignature
    ) {
        self.version = version
        self.roomId = roomId
        self.senderPeerId = senderPeerId
        self.senderIdentityPublicKey = senderIdentityPublicKey
        self.ephemeralXWingPublicKey = ephemeralXWingPublicKey
        self.nonce = nonce
        self.signature = signature
    }

    public static func canonicalUnsignedBytes(
        version: UInt8,
        roomId: String,
        senderPeerId: String,
        senderIdentityPublicKey: IdentityPublicKey,
        ephemeralXWingPublicKey: Data,
        nonce: Data
    ) -> Data {
        var out = Data()
        out.append(version)
        out.appendLengthPrefixed(Data(roomId.utf8))
        out.appendLengthPrefixed(Data(senderPeerId.utf8))
        out.appendLengthPrefixed(senderIdentityPublicKey.canonicalBundle)
        out.appendLengthPrefixed(ephemeralXWingPublicKey)
        out.appendLengthPrefixed(nonce)
        return out
    }

    public func canonicalUnsignedBytes() -> Data {
        Self.canonicalUnsignedBytes(
            version: version,
            roomId: roomId,
            senderPeerId: senderPeerId,
            senderIdentityPublicKey: senderIdentityPublicKey,
            ephemeralXWingPublicKey: ephemeralXWingPublicKey,
            nonce: nonce
        )
    }

    public func canonicalFullBytes() -> Data {
        var out = canonicalUnsignedBytes()
        out.appendLengthPrefixed(signature.ed25519)
        out.appendLengthPrefixed(signature.mldsa65)
        return out
    }
}

public struct HandshakeResponse: Codable, Sendable, Equatable {
    public static let signatureDomain = "ChatRoom-v1-hs-resp"

    public let version: UInt8
    public let roomId: String
    public let senderPeerId: String
    public let senderIdentityPublicKey: IdentityPublicKey
    public let xwingEncapsulated: Data
    public let nonce: Data
    public let initTranscriptHash: Data
    public let signature: HybridSignature

    public init(
        version: UInt8 = ChatCryptoCoreModule.protocolVersion,
        roomId: String,
        senderPeerId: String,
        senderIdentityPublicKey: IdentityPublicKey,
        xwingEncapsulated: Data,
        nonce: Data,
        initTranscriptHash: Data,
        signature: HybridSignature
    ) {
        self.version = version
        self.roomId = roomId
        self.senderPeerId = senderPeerId
        self.senderIdentityPublicKey = senderIdentityPublicKey
        self.xwingEncapsulated = xwingEncapsulated
        self.nonce = nonce
        self.initTranscriptHash = initTranscriptHash
        self.signature = signature
    }

    public static func canonicalUnsignedBytes(
        version: UInt8,
        roomId: String,
        senderPeerId: String,
        senderIdentityPublicKey: IdentityPublicKey,
        xwingEncapsulated: Data,
        nonce: Data,
        initTranscriptHash: Data
    ) -> Data {
        var out = Data()
        out.append(version)
        out.appendLengthPrefixed(Data(roomId.utf8))
        out.appendLengthPrefixed(Data(senderPeerId.utf8))
        out.appendLengthPrefixed(senderIdentityPublicKey.canonicalBundle)
        out.appendLengthPrefixed(xwingEncapsulated)
        out.appendLengthPrefixed(nonce)
        out.appendLengthPrefixed(initTranscriptHash)
        return out
    }

    public func canonicalUnsignedBytes() -> Data {
        Self.canonicalUnsignedBytes(
            version: version,
            roomId: roomId,
            senderPeerId: senderPeerId,
            senderIdentityPublicKey: senderIdentityPublicKey,
            xwingEncapsulated: xwingEncapsulated,
            nonce: nonce,
            initTranscriptHash: initTranscriptHash
        )
    }

    public func canonicalFullBytes() -> Data {
        var out = canonicalUnsignedBytes()
        out.appendLengthPrefixed(signature.ed25519)
        out.appendLengthPrefixed(signature.mldsa65)
        return out
    }
}

public enum HandshakeWirePacket: Codable, Sendable, Equatable {
    case initMessage(HandshakeInit)
    case responseMessage(HandshakeResponse)

    public func encoded() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decode(from data: Data) throws -> HandshakeWirePacket {
        do {
            return try JSONDecoder().decode(HandshakeWirePacket.self, from: data)
        } catch {
            throw CryptoProtocolError.invalidWireFormat("Failed to decode HandshakeWirePacket")
        }
    }
}
