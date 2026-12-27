import CryptoKit
import Foundation

public struct HandshakeEstablishedResult: Sendable {
    public let roomId: String
    public let localPeerId: String
    public let remotePeerId: String
    public let remoteIdentityPublicKey: IdentityPublicKey
    public let safetyNumber: SafetyNumber
    public let trustState: PeerTrustState
    public let ratchetSession: SymmetricRatchetSession
}

public struct HandshakeInitiator: Sendable {
    public let roomId: String
    public let localIdentity: IdentityKeyPair
    public let initMessage: HandshakeInit
    private let ephemeralPrivateKey: XWingMLKEM768X25519.PrivateKey
    private let initTranscriptHash: Data

    public init(roomId: String, localIdentity: IdentityKeyPair) throws {
        let ephemeral = try XWingMLKEM768X25519.PrivateKey.generate()
        let nonce = try Zeroize.randomBytes(count: 32)
        let unsigned = HandshakeInit.canonicalUnsignedBytes(
            version: ChatCryptoCoreModule.protocolVersion,
            roomId: roomId,
            senderPeerId: localIdentity.peerId,
            senderIdentityPublicKey: localIdentity.publicKey,
            ephemeralXWingPublicKey: ephemeral.publicKey.rawRepresentation,
            nonce: nonce
        )
        let signature = try localIdentity.signHybrid(unsigned, domain: HandshakeInit.signatureDomain)
        let message = HandshakeInit(
            version: ChatCryptoCoreModule.protocolVersion,
            roomId: roomId,
            senderPeerId: localIdentity.peerId,
            senderIdentityPublicKey: localIdentity.publicKey,
            ephemeralXWingPublicKey: ephemeral.publicKey.rawRepresentation,
            nonce: nonce,
            signature: signature
        )

        self.roomId = roomId
        self.localIdentity = localIdentity
        self.ephemeralPrivateKey = ephemeral
        self.initMessage = message
        self.initTranscriptHash = Data(SHA256.hash(data: message.canonicalFullBytes()))
    }

    public func complete(
        with response: HandshakeResponse,
        trustStore: (any TrustStore)? = nil,
        profile: String = "default"
    ) throws -> HandshakeEstablishedResult {
        guard response.version == ChatCryptoCoreModule.protocolVersion else {
            throw CryptoProtocolError.unsupportedProtocolVersion(response.version)
        }
        guard response.roomId == roomId else {
            throw CryptoProtocolError.roomIdMismatch
        }
        guard response.senderPeerId == response.senderIdentityPublicKey.peerId else {
            throw CryptoProtocolError.peerIdMismatch
        }
        guard response.nonce.count == 32 else {
            throw CryptoProtocolError.invalidWireFormat("HandshakeResponse nonce must be 32 bytes")
        }
        guard Zeroize.constantTimeEqual(response.initTranscriptHash, initTranscriptHash) else {
            throw CryptoProtocolError.transcriptMismatch
        }
        guard response.senderIdentityPublicKey.verifyHybridSignature(
            response.signature,
            for: response.canonicalUnsignedBytes(),
            domain: HandshakeResponse.signatureDomain
        ) else {
            throw CryptoProtocolError.invalidSignature
        }

        let trustState = try evaluateTrust(
            peerId: response.senderPeerId,
            observedPublicKey: response.senderIdentityPublicKey,
            trustStore: trustStore,
            profile: profile
        )

        let sharedSecret: SymmetricKey
        do {
            sharedSecret = try ephemeralPrivateKey.decapsulate(response.xwingEncapsulated)
        } catch {
            throw CryptoProtocolError.invalidKeyMaterial("X-Wing decapsulation failed")
        }

        let ratchet = deriveDirectionalRatchet(
            sharedSecret: sharedSecret,
            initMessage: initMessage,
            response: response,
            roomId: roomId,
            localPeerId: localIdentity.peerId,
            remotePeerId: response.senderPeerId
        )

        let safetyNumber = SafetyNumber.compute(
            local: localIdentity.publicKey,
            remote: response.senderIdentityPublicKey
        )

        return HandshakeEstablishedResult(
            roomId: roomId,
            localPeerId: localIdentity.peerId,
            remotePeerId: response.senderPeerId,
            remoteIdentityPublicKey: response.senderIdentityPublicKey,
            safetyNumber: safetyNumber,
            trustState: trustState,
            ratchetSession: ratchet
        )
    }
}

public enum HandshakeResponder {
    public static func respond(
        to initMessage: HandshakeInit,
        expectedRoomId: String,
        localIdentity: IdentityKeyPair,
        trustStore: (any TrustStore)? = nil,
        profile: String = "default"
    ) throws -> (response: HandshakeResponse, established: HandshakeEstablishedResult) {
        guard initMessage.version == ChatCryptoCoreModule.protocolVersion else {
            throw CryptoProtocolError.unsupportedProtocolVersion(initMessage.version)
        }
        guard initMessage.roomId == expectedRoomId else {
            throw CryptoProtocolError.roomIdMismatch
        }
        guard initMessage.senderPeerId == initMessage.senderIdentityPublicKey.peerId else {
            throw CryptoProtocolError.peerIdMismatch
        }
        guard initMessage.nonce.count == 32 else {
            throw CryptoProtocolError.invalidWireFormat("HandshakeInit nonce must be 32 bytes")
        }
        guard initMessage.senderIdentityPublicKey.verifyHybridSignature(
            initMessage.signature,
            for: initMessage.canonicalUnsignedBytes(),
            domain: HandshakeInit.signatureDomain
        ) else {
            throw CryptoProtocolError.invalidSignature
        }

        let trustState = try evaluateTrust(
            peerId: initMessage.senderPeerId,
            observedPublicKey: initMessage.senderIdentityPublicKey,
            trustStore: trustStore,
            profile: profile
        )

        let encapsulation: KEM.EncapsulationResult
        do {
            let initiatorEphemeralPub = try XWingMLKEM768X25519.PublicKey(
                rawRepresentation: initMessage.ephemeralXWingPublicKey
            )
            encapsulation = try initiatorEphemeralPub.encapsulate()
        } catch {
            throw CryptoProtocolError.invalidKeyMaterial("X-Wing encapsulation failed")
        }

        let initHash = Data(SHA256.hash(data: initMessage.canonicalFullBytes()))
        let nonce = try Zeroize.randomBytes(count: 32)
        let unsigned = HandshakeResponse.canonicalUnsignedBytes(
            version: ChatCryptoCoreModule.protocolVersion,
            roomId: expectedRoomId,
            senderPeerId: localIdentity.peerId,
            senderIdentityPublicKey: localIdentity.publicKey,
            xwingEncapsulated: encapsulation.encapsulated,
            nonce: nonce,
            initTranscriptHash: initHash
        )
        let signature = try localIdentity.signHybrid(unsigned, domain: HandshakeResponse.signatureDomain)
        let response = HandshakeResponse(
            version: ChatCryptoCoreModule.protocolVersion,
            roomId: expectedRoomId,
            senderPeerId: localIdentity.peerId,
            senderIdentityPublicKey: localIdentity.publicKey,
            xwingEncapsulated: encapsulation.encapsulated,
            nonce: nonce,
            initTranscriptHash: initHash,
            signature: signature
        )

        let ratchet = deriveDirectionalRatchet(
            sharedSecret: encapsulation.sharedSecret,
            initMessage: initMessage,
            response: response,
            roomId: expectedRoomId,
            localPeerId: localIdentity.peerId,
            remotePeerId: initMessage.senderPeerId
        )

        let safetyNumber = SafetyNumber.compute(
            local: localIdentity.publicKey,
            remote: initMessage.senderIdentityPublicKey
        )

        let established = HandshakeEstablishedResult(
            roomId: expectedRoomId,
            localPeerId: localIdentity.peerId,
            remotePeerId: initMessage.senderPeerId,
            remoteIdentityPublicKey: initMessage.senderIdentityPublicKey,
            safetyNumber: safetyNumber,
            trustState: trustState,
            ratchetSession: ratchet
        )
        return (response, established)
    }
}

private func evaluateTrust(
    peerId: String,
    observedPublicKey: IdentityPublicKey,
    trustStore: (any TrustStore)?,
    profile: String
) throws -> PeerTrustState {
    guard let trustStore else {
        return .unverified(fingerprint: observedPublicKey.fingerprint)
    }
    let state = try trustStore.trustState(for: peerId, observedPublicKey: observedPublicKey, profile: profile)
    if case .keyChanged(let expected, let observed) = state {
        throw CryptoProtocolError.pinnedKeyMismatch(expected: expected, observed: observed)
    }
    return state
}

private func deriveDirectionalRatchet(
    sharedSecret: SymmetricKey,
    initMessage: HandshakeInit,
    response: HandshakeResponse,
    roomId: String,
    localPeerId: String,
    remotePeerId: String
) -> SymmetricRatchetSession {
    var transcript = Data()
    transcript.append(initMessage.canonicalFullBytes())
    transcript.append(response.canonicalFullBytes())
    let transcriptHash = Data(SHA256.hash(data: transcript))

    let rootKey = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: sharedSecret,
        salt: transcriptHash,
        info: Data("ChatRoom-v1-root".utf8),
        outputByteCount: 32
    )

    let lowToHigh = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: rootKey,
        salt: transcriptHash,
        info: Data("ChatRoom-v1-low-to-high".utf8),
        outputByteCount: 32
    )
    let highToLow = HKDF<SHA256>.deriveKey(
        inputKeyMaterial: rootKey,
        salt: transcriptHash,
        info: Data("ChatRoom-v1-high-to-low".utf8),
        outputByteCount: 32
    )

    let lowData = lowToHigh.withUnsafeBytes { Data($0) }
    let highData = highToLow.withUnsafeBytes { Data($0) }

    let isLocalLow = localPeerId < remotePeerId
    return SymmetricRatchetSession(
        roomId: roomId,
        localPeerId: localPeerId,
        remotePeerId: remotePeerId,
        sendChainKey: isLocalLow ? lowData : highData,
        recvChainKey: isLocalLow ? highData : lowData
    )
}
