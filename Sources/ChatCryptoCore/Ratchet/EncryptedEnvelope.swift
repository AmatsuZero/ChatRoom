import Foundation

public enum PayloadType: UInt8, Codable, Sendable, Equatable {
    case text = 1
    case control = 2
    case callSignal = 3
}

public struct EncryptedMessageFrame: Codable, Sendable, Equatable {
    public let version: UInt8
    public let roomId: String
    public let senderPeerId: String
    public let recipientPeerId: String
    public let sequence: UInt64
    public let payloadType: PayloadType
    public let ciphertext: Data
    public let tag: Data

    public init(
        version: UInt8 = ChatCryptoCoreModule.protocolVersion,
        roomId: String,
        senderPeerId: String,
        recipientPeerId: String,
        sequence: UInt64,
        payloadType: PayloadType,
        ciphertext: Data,
        tag: Data
    ) {
        self.version = version
        self.roomId = roomId
        self.senderPeerId = senderPeerId
        self.recipientPeerId = recipientPeerId
        self.sequence = sequence
        self.payloadType = payloadType
        self.ciphertext = ciphertext
        self.tag = tag
    }

    public func aadBytes() -> Data {
        var out = Data()
        out.append(version)
        out.appendLengthPrefixed(Data(roomId.utf8))
        out.appendLengthPrefixed(Data(senderPeerId.utf8))
        out.appendLengthPrefixed(Data(recipientPeerId.utf8))
        out.appendBigEndianUInt64(sequence)
        out.append(payloadType.rawValue)
        return out
    }

    public func encoded() throws -> Data {
        try JSONEncoder().encode(self)
    }

    public static func decode(from data: Data) throws -> EncryptedMessageFrame {
        do {
            return try JSONDecoder().decode(EncryptedMessageFrame.self, from: data)
        } catch {
            throw CryptoProtocolError.invalidWireFormat("Failed to decode EncryptedMessageFrame")
        }
    }
}
