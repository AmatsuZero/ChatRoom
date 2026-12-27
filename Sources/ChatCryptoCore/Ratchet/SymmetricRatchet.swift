import CryptoKit
import Foundation

public struct ForwardSecrecyAuditReport: Sendable, Equatable, Codable {
    public let totalHistoricalMessages: Int
    public let decryptedWithLaterKeyCount: Int
    public let ciphertextLengths: [Int]
    public let passed: Bool
}

public struct SymmetricRatchetSession: Sendable {
    public static let maxSkippedMessageKeys: Int = 64

    public let roomId: String
    public let localPeerId: String
    public let remotePeerId: String

    private var sendChainKey: Data
    private var recvChainKey: Data
    public private(set) var sendSequence: UInt64 = 0
    public private(set) var nextExpectedRecvSequence: UInt64 = 0
    private var skippedRecvKeys: [UInt64: Data] = [:]
    public private(set) var isDestroyed: Bool = false

    public init(
        roomId: String,
        localPeerId: String,
        remotePeerId: String,
        sendChainKey: Data,
        recvChainKey: Data
    ) {
        self.roomId = roomId
        self.localPeerId = localPeerId
        self.remotePeerId = remotePeerId
        self.sendChainKey = sendChainKey
        self.recvChainKey = recvChainKey
    }

    public mutating func encrypt(
        _ plaintext: Data,
        payloadType: PayloadType = .text
    ) throws -> EncryptedMessageFrame {
        let (frame, mutKey) = try encryptCapturingAuditKey(plaintext, payloadType: payloadType)
        var wipe = mutKey
        Zeroize.clear(&wipe)
        return frame
    }

    public mutating func encryptText(_ text: String) throws -> EncryptedMessageFrame {
        try encrypt(Data(text.utf8), payloadType: .text)
    }

    /// Encrypts a message and returns the ephemeral message key for V5 forward-secrecy audits.
    /// Callers MUST zeroize the returned key immediately after auditing.
    public mutating func encryptCapturingAuditKey(
        _ plaintext: Data,
        payloadType: PayloadType = .text
    ) throws -> (frame: EncryptedMessageFrame, auditMessageKey: Data) {
        guard !isDestroyed else { throw CryptoProtocolError.sessionDestroyed }
        guard sendChainKey.count == 32 else { throw CryptoProtocolError.sessionNotEstablished }

        let seq = sendSequence
        let (nextChain, messageKey) = Self.advanceChain(sendChainKey)
        Zeroize.clear(&sendChainKey)
        sendChainKey = nextChain
        sendSequence = seq + 1

        var padded = try FixedLengthPadding.pad(plaintext)
        defer { Zeroize.clear(&padded) }

        let frame = try Self.sealWithMessageKey(
            paddedPlaintext: padded,
            messageKeyData: messageKey,
            roomId: roomId,
            senderPeerId: localPeerId,
            recipientPeerId: remotePeerId,
            sequence: seq,
            payloadType: payloadType
        )
        return (frame, messageKey)
    }

    public mutating func decrypt(_ frame: EncryptedMessageFrame) throws -> Data {
        guard !isDestroyed else { throw CryptoProtocolError.sessionDestroyed }
        guard recvChainKey.count == 32 else { throw CryptoProtocolError.sessionNotEstablished }
        guard frame.version == ChatCryptoCoreModule.protocolVersion else {
            throw CryptoProtocolError.unsupportedProtocolVersion(frame.version)
        }
        guard frame.roomId == roomId else {
            throw CryptoProtocolError.roomIdMismatch
        }
        guard frame.senderPeerId == remotePeerId, frame.recipientPeerId == localPeerId else {
            throw CryptoProtocolError.peerIdMismatch
        }
        guard frame.tag.count == 16 else {
            throw CryptoProtocolError.authenticationFailed
        }

        // Case 1: Previously skipped out-of-order message.
        if let skippedKey = skippedRecvKeys[frame.sequence] {
            var keyCopy = skippedKey
            defer { Zeroize.clear(&keyCopy) }
            let plaintext = try Self.openWithMessageKey(frame: frame, messageKeyData: keyCopy)
            if var removed = skippedRecvKeys.removeValue(forKey: frame.sequence) {
                Zeroize.clear(&removed)
            }
            return plaintext
        }

        // Case 2: Already-consumed sequence number -> Replay attack.
        if frame.sequence < nextExpectedRecvSequence {
            throw CryptoProtocolError.replayedSequence(frame.sequence)
        }

        // Case 3: Future sequence number -> validate skip window BEFORE mutating state.
        let gap = frame.sequence - nextExpectedRecvSequence
        guard gap <= UInt64(Self.maxSkippedMessageKeys) else {
            throw CryptoProtocolError.sequenceWindowExceeded(
                expected: nextExpectedRecvSequence,
                observed: frame.sequence
            )
        }

        // Speculatively derive chain up to frame.sequence; only commit state if AEAD succeeds!
        var tempChain = recvChainKey
        var tempSkipped: [UInt64: Data] = [:]
        var cursor = nextExpectedRecvSequence
        while cursor < frame.sequence {
            let (nextChain, skippedMsgKey) = Self.advanceChain(tempChain)
            Zeroize.clear(&tempChain)
            tempChain = nextChain
            tempSkipped[cursor] = skippedMsgKey
            cursor += 1
        }
        var (finalChain, targetMsgKey) = Self.advanceChain(tempChain)
        Zeroize.clear(&tempChain)
        defer { Zeroize.clear(&targetMsgKey) }

        do {
            let plaintext = try Self.openWithMessageKey(frame: frame, messageKeyData: targetMsgKey)

            // AEAD verified -> commit ratchet advancement & zeroize previous chain key.
            Zeroize.clear(&recvChainKey)
            recvChainKey = finalChain
            nextExpectedRecvSequence = frame.sequence + 1
            for (k, v) in tempSkipped {
                skippedRecvKeys[k] = v
            }
            pruneSkippedKeysIfNeeded()
            return plaintext
        } catch {
            // AEAD failed (tampered frame) -> rollback & zeroize speculative keys so attacker cannot desync ratchet.
            Zeroize.clear(&finalChain)
            for key in Array(tempSkipped.keys) {
                if var val = tempSkipped.removeValue(forKey: key) {
                    Zeroize.clear(&val)
                }
            }
            throw error
        }
    }

    public mutating func decryptText(_ frame: EncryptedMessageFrame) throws -> String {
        let data = try decrypt(frame)
        guard let text = String(data: data, encoding: .utf8) else {
            throw CryptoProtocolError.invalidWireFormat("Decrypted payload is not valid UTF-8")
        }
        return text
    }

    public mutating func destroy() {
        Zeroize.clear(&sendChainKey)
        Zeroize.clear(&recvChainKey)
        for key in Array(skippedRecvKeys.keys) {
            if var val = skippedRecvKeys.removeValue(forKey: key) {
                Zeroize.clear(&val)
            }
        }
        isDestroyed = true
    }

    /// Exports current chain state for V5 forward-secrecy verification tests.
    public func currentSendChainSnapshotForAudit() -> Data {
        sendChainKey
    }

    /// Attempts to decrypt a frame using an arbitrary candidate 32-byte key (used in V5 audits).
    public static func attemptDecryptForAudit(
        frame: EncryptedMessageFrame,
        candidateKeyData: Data
    ) -> Bool {
        guard candidateKeyData.count == 32 else { return false }
        return (try? openWithMessageKey(frame: frame, messageKeyData: candidateKeyData)) != nil
    }

    /// Self-contained V5 Forward Secrecy proof:
    /// Establishes a real hybrid PQ session, sends 5 messages, compromises message #5's key
    /// and the post-#5 chain state, then attempts to decrypt historical messages #1..#4.
    public static func runForwardSecrecySelfCheck() throws -> ForwardSecrecyAuditReport {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let initiator = try HandshakeInitiator(roomId: "v5-audit-room", localIdentity: alice)
        let (response, _) = try HandshakeResponder.respond(
            to: initiator.initMessage,
            expectedRoomId: "v5-audit-room",
            localIdentity: bob
        )
        var session = try initiator.complete(with: response).ratchetSession

        var historicalFrames: [EncryptedMessageFrame] = []
        var leakedKey5 = Data()
        defer {
            Zeroize.clear(&leakedKey5)
            session.destroy()
        }

        for idx in 1...5 {
            let (frame, msgKey) = try session.encryptCapturingAuditKey(
                Data("Historical secret message #\(idx)".utf8)
            )
            if idx < 5 {
                historicalFrames.append(frame)
                var wipe = msgKey
                Zeroize.clear(&wipe)
            } else {
                leakedKey5 = msgKey
            }
        }

        var postChain = session.currentSendChainSnapshotForAudit()
        defer { Zeroize.clear(&postChain) }
        var (nextChainFromPost, nextMsgKeyFromPost) = advanceChain(postChain)
        defer {
            Zeroize.clear(&nextChainFromPost)
            Zeroize.clear(&nextMsgKeyFromPost)
        }

        let candidateKeys = [leakedKey5, postChain, nextChainFromPost, nextMsgKeyFromPost]
        var decryptedCount = 0
        for frame in historicalFrames {
            if candidateKeys.contains(where: { attemptDecryptForAudit(frame: frame, candidateKeyData: $0) }) {
                decryptedCount += 1
            }
        }

        let lengths = historicalFrames.map { $0.ciphertext.count }
        let allAligned = lengths.allSatisfy { FixedLengthPadding.buckets.contains($0) }
        return ForwardSecrecyAuditReport(
            totalHistoricalMessages: historicalFrames.count,
            decryptedWithLaterKeyCount: decryptedCount,
            ciphertextLengths: lengths,
            passed: decryptedCount == 0 && allAligned
        )
    }

    private mutating func pruneSkippedKeysIfNeeded() {
        while skippedRecvKeys.count > Self.maxSkippedMessageKeys {
            if let oldest = skippedRecvKeys.keys.min(), var removed = skippedRecvKeys.removeValue(forKey: oldest) {
                Zeroize.clear(&removed)
            } else {
                break
            }
        }
    }

    private static func advanceChain(_ chainKeyData: Data) -> (nextChainKey: Data, messageKey: Data) {
        let ikm = SymmetricKey(data: chainKeyData)
        let nextChain = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: Data(),
            info: Data("ChatRoom-v1-chain".utf8),
            outputByteCount: 32
        )
        let msgKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: Data(),
            info: Data("ChatRoom-v1-msg".utf8),
            outputByteCount: 32
        )
        return (
            nextChain.withUnsafeBytes { Data($0) },
            msgKey.withUnsafeBytes { Data($0) }
        )
    }

    private static func deriveNonce(from messageKeyData: Data) throws -> ChaChaPoly.Nonce {
        let nonceKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: messageKeyData),
            salt: Data(),
            info: Data("ChatRoom-v1-nonce".utf8),
            outputByteCount: 12
        )
        let nonceData = nonceKey.withUnsafeBytes { Data($0) }
        return try ChaChaPoly.Nonce(data: nonceData)
    }

    private static func sealWithMessageKey(
        paddedPlaintext: Data,
        messageKeyData: Data,
        roomId: String,
        senderPeerId: String,
        recipientPeerId: String,
        sequence: UInt64,
        payloadType: PayloadType
    ) throws -> EncryptedMessageFrame {
        let placeholder = EncryptedMessageFrame(
            version: ChatCryptoCoreModule.protocolVersion,
            roomId: roomId,
            senderPeerId: senderPeerId,
            recipientPeerId: recipientPeerId,
            sequence: sequence,
            payloadType: payloadType,
            ciphertext: Data(),
            tag: Data()
        )
        let nonce = try deriveNonce(from: messageKeyData)
        let sealed = try ChaChaPoly.seal(
            paddedPlaintext,
            using: SymmetricKey(data: messageKeyData),
            nonce: nonce,
            authenticating: placeholder.aadBytes()
        )
        return EncryptedMessageFrame(
            version: ChatCryptoCoreModule.protocolVersion,
            roomId: roomId,
            senderPeerId: senderPeerId,
            recipientPeerId: recipientPeerId,
            sequence: sequence,
            payloadType: payloadType,
            ciphertext: sealed.ciphertext,
            tag: sealed.tag
        )
    }

    private static func openWithMessageKey(
        frame: EncryptedMessageFrame,
        messageKeyData: Data
    ) throws -> Data {
        let nonce = try deriveNonce(from: messageKeyData)
        let box: ChaChaPoly.SealedBox
        do {
            box = try ChaChaPoly.SealedBox(
                nonce: nonce,
                ciphertext: frame.ciphertext,
                tag: frame.tag
            )
        } catch {
            throw CryptoProtocolError.authenticationFailed
        }

        var padded: Data
        do {
            padded = try ChaChaPoly.open(
                box,
                using: SymmetricKey(data: messageKeyData),
                authenticating: frame.aadBytes()
            )
        } catch {
            throw CryptoProtocolError.authenticationFailed
        }
        defer { Zeroize.clear(&padded) }
        return try FixedLengthPadding.unpad(padded)
    }
}
