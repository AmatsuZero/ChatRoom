import ChatCryptoCore
import Foundation
import Testing

@Suite("Adversarial Crypto Boundary Tests (V4 Tamper/Replay & V5 Forward Secrecy)")
struct AdversarialCryptoTests {
    @Test func tamperingEitherHybridSignatureRejectsHandshake() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let initiator = try HandshakeInitiator(roomId: "room-sig", localIdentity: alice)

        // Flip 1 bit in Ed25519 signature while keeping ML-DSA-65 intact.
        var badEd = initiator.initMessage.signature.ed25519
        badEd[0] ^= 0x01
        let tamperedEdInit = HandshakeInit(
            version: initiator.initMessage.version,
            roomId: initiator.initMessage.roomId,
            senderPeerId: initiator.initMessage.senderPeerId,
            senderIdentityPublicKey: initiator.initMessage.senderIdentityPublicKey,
            ephemeralXWingPublicKey: initiator.initMessage.ephemeralXWingPublicKey,
            nonce: initiator.initMessage.nonce,
            signature: HybridSignature(ed25519: badEd, mldsa65: initiator.initMessage.signature.mldsa65)
        )
        #expect(throws: CryptoProtocolError.invalidSignature) {
            _ = try HandshakeResponder.respond(
                to: tamperedEdInit,
                expectedRoomId: "room-sig",
                localIdentity: bob
            )
        }

        // Flip 1 bit in ML-DSA-65 signature while keeping Ed25519 intact.
        var badPQ = initiator.initMessage.signature.mldsa65
        badPQ[0] ^= 0x01
        let tamperedPQInit = HandshakeInit(
            version: initiator.initMessage.version,
            roomId: initiator.initMessage.roomId,
            senderPeerId: initiator.initMessage.senderPeerId,
            senderIdentityPublicKey: initiator.initMessage.senderIdentityPublicKey,
            ephemeralXWingPublicKey: initiator.initMessage.ephemeralXWingPublicKey,
            nonce: initiator.initMessage.nonce,
            signature: HybridSignature(ed25519: initiator.initMessage.signature.ed25519, mldsa65: badPQ)
        )
        #expect(throws: CryptoProtocolError.invalidSignature) {
            _ = try HandshakeResponder.respond(
                to: tamperedPQInit,
                expectedRoomId: "room-sig",
                localIdentity: bob
            )
        }
    }

    @Test func v4SingleBitCiphertextOrAADTamperRejectedWithoutDesyncingRatchet() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let initiator = try HandshakeInitiator(roomId: "room-v4", localIdentity: alice)
        let (resp, bobEst) = try HandshakeResponder.respond(
            to: initiator.initMessage,
            expectedRoomId: "room-v4",
            localIdentity: bob
        )
        let aliceEst = try initiator.complete(with: resp)

        var aliceSession = aliceEst.ratchetSession
        var bobSession = bobEst.ratchetSession

        let validFrame = try aliceSession.encryptText("SECRET_TOKEN_9981")

        // Flip 1 bit in ciphertext -> must fail AEAD AND NOT advance Bob's ratchet!
        var badCipher = validFrame.ciphertext
        badCipher[badCipher.count / 2] ^= 0x01
        let tamperedFrame = EncryptedMessageFrame(
            version: validFrame.version,
            roomId: validFrame.roomId,
            senderPeerId: validFrame.senderPeerId,
            recipientPeerId: validFrame.recipientPeerId,
            sequence: validFrame.sequence,
            payloadType: validFrame.payloadType,
            ciphertext: badCipher,
            tag: validFrame.tag
        )
        #expect(throws: CryptoProtocolError.authenticationFailed) {
            _ = try bobSession.decryptText(tamperedFrame)
        }

        // Flip payloadType in AAD -> must fail AEAD.
        let tamperedAAD = EncryptedMessageFrame(
            version: validFrame.version,
            roomId: validFrame.roomId,
            senderPeerId: validFrame.senderPeerId,
            recipientPeerId: validFrame.recipientPeerId,
            sequence: validFrame.sequence,
            payloadType: .control,
            ciphertext: validFrame.ciphertext,
            tag: validFrame.tag
        )
        #expect(throws: CryptoProtocolError.authenticationFailed) {
            _ = try bobSession.decryptText(tamperedAAD)
        }

        // Genuine frame still decrypts cleanly because failed tampered frames rolled back speculative state.
        #expect(try bobSession.decryptText(validFrame) == "SECRET_TOKEN_9981")

        // Replaying the genuine frame is rejected.
        #expect(throws: CryptoProtocolError.replayedSequence(0)) {
            _ = try bobSession.decryptText(validFrame)
        }
    }

    @Test func v4SequenceJumpBeyondSkipWindowRejected() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let initiator = try HandshakeInitiator(roomId: "room-win", localIdentity: alice)
        let (resp, bobEst) = try HandshakeResponder.respond(
            to: initiator.initMessage,
            expectedRoomId: "room-win",
            localIdentity: bob
        )
        let aliceEst = try initiator.complete(with: resp)

        var aliceSession = aliceEst.ratchetSession
        var bobSession = bobEst.ratchetSession

        var lastFrame: EncryptedMessageFrame?
        for i in 0...65 {
            lastFrame = try aliceSession.encryptText("msg-\(i)")
        }
        let jumpedFrame = try #require(lastFrame)
        #expect(throws: CryptoProtocolError.sequenceWindowExceeded(expected: 0, observed: 65)) {
            _ = try bobSession.decryptText(jumpedFrame)
        }
    }

    @Test func v5ForwardSecrecyPreventsDecryptingHistoricalMessagesWithLaterKey() throws {
        let report = try SymmetricRatchetSession.runForwardSecrecySelfCheck()
        #expect(report.passed)
        #expect(report.totalHistoricalMessages == 4)
        #expect(report.decryptedWithLaterKeyCount == 0)
        #expect(report.ciphertextLengths.allSatisfy { FixedLengthPadding.buckets.contains($0) })
    }
}
