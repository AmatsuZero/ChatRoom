import Foundation

public enum CryptoProtocolError: Error, Sendable, Equatable, CustomStringConvertible {
    case unsupportedProtocolVersion(UInt8)
    case invalidKeyMaterial(String)
    case invalidWireFormat(String)
    case invalidSignature
    case peerIdMismatch
    case roomIdMismatch
    case transcriptMismatch
    case pinnedKeyMismatch(expected: String, observed: String)
    case payloadTooLarge(actual: Int, maxAllowed: Int)
    case invalidPadding
    case authenticationFailed
    case replayedSequence(UInt64)
    case sequenceWindowExceeded(expected: UInt64, observed: UInt64)
    case sessionNotEstablished
    case sessionDestroyed
    case randomGenerationFailed
    case storageFailure(String)

    public var description: String {
        switch self {
        case .unsupportedProtocolVersion(let version):
            return "Unsupported protocol version: \(version)"
        case .invalidKeyMaterial(let detail):
            return "Invalid key material: \(detail)"
        case .invalidWireFormat(let detail):
            return "Invalid wire format: \(detail)"
        case .invalidSignature:
            return "Hybrid identity signature verification failed"
        case .peerIdMismatch:
            return "Declared peerId does not match identity public key"
        case .roomIdMismatch:
            return "Handshake roomId mismatch"
        case .transcriptMismatch:
            return "Handshake transcript hash mismatch"
        case .pinnedKeyMismatch(let expected, let observed):
            return "Pinned identity key changed (expected: \(expected), observed: \(observed))"
        case .payloadTooLarge(let actual, let maxAllowed):
            return "Plaintext payload too large: \(actual) bytes (max \(maxAllowed))"
        case .invalidPadding:
            return "Invalid fixed-length padding framing"
        case .authenticationFailed:
            return "AEAD authentication failed (ciphertext or AAD tampered)"
        case .replayedSequence(let seq):
            return "Replayed message sequence detected: \(seq)"
        case .sequenceWindowExceeded(let expected, let observed):
            return "Message sequence jump exceeded skip window (expected >= \(expected), got \(observed))"
        case .sessionNotEstablished:
            return "Ratchet session is not established"
        case .sessionDestroyed:
            return "Ratchet session has been destroyed"
        case .randomGenerationFailed:
            return "Cryptographic random byte generation failed"
        case .storageFailure(let detail):
            return "Key/Trust store failure: \(detail)"
        }
    }
}
