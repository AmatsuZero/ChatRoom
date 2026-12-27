import ChatCryptoCore
import Foundation
import Testing

@Suite("Hybrid Post-Quantum Handshake")
struct HandshakeTests {
    @Test func identityKeyPairSerializationAndPeerIdDeterminism() throws {
        let original = try IdentityKeyPair.generate()
        #expect(original.peerId.count == 32)
        #expect(original.fingerprint.count == 64)

        var secret = try original.serializedSecretRepresentation()
        let restored = try IdentityKeyPair(serializedSecretRepresentation: secret)
        Zeroize.clear(&secret)

        #expect(secret.isEmpty)
        #expect(restored.peerId == original.peerId)
        #expect(restored.publicKey == original.publicKey)
        #expect(restored.fingerprint == original.fingerprint)
    }

    @Test func inMemoryKeyStoreIsolatesProfiles() throws {
        let store = InMemoryKeyStore()
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()

        try store.saveIdentity(alice, profile: "alice")
        try store.saveIdentity(bob, profile: "bob")

        #expect(try store.loadIdentity(profile: "alice")?.peerId == alice.peerId)
        #expect(try store.loadIdentity(profile: "bob")?.peerId == bob.peerId)
        #expect(try store.loadIdentity(profile: "charlie") == nil)

        try store.deleteIdentity(profile: "alice")
        #expect(try store.loadIdentity(profile: "alice") == nil)
        #expect(try store.loadIdentity(profile: "bob")?.peerId == bob.peerId)
    }

    @Test func hybridXWingHandshakeEstablishesBidirectionalChannelUnder64KB() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let roomId = "room-pq-test"

        let initiator = try HandshakeInitiator(roomId: roomId, localIdentity: alice)
        let initWire = try HandshakeWirePacket.initMessage(initiator.initMessage).encoded()
        #expect(initWire.count < 65_536) // Verify Risk #1: MLDSA65 + XWing fits comfortably under 64 KB limit.

        let decodedInit = try HandshakeWirePacket.decode(from: initWire)
        guard case .initMessage(let receivedInit) = decodedInit else {
            Issue.record("Expected initMessage")
            return
        }

        let (response, bobEstablished) = try HandshakeResponder.respond(
            to: receivedInit,
            expectedRoomId: roomId,
            localIdentity: bob
        )
        let respWire = try HandshakeWirePacket.responseMessage(response).encoded()
        #expect(respWire.count < 65_536)

        let decodedResp = try HandshakeWirePacket.decode(from: respWire)
        guard case .responseMessage(let receivedResp) = decodedResp else {
            Issue.record("Expected responseMessage")
            return
        }

        let aliceEstablished = try initiator.complete(with: receivedResp)

        #expect(aliceEstablished.safetyNumber == bobEstablished.safetyNumber)
        #expect(aliceEstablished.remotePeerId == bob.peerId)
        #expect(bobEstablished.remotePeerId == alice.peerId)

        var aliceSession = aliceEstablished.ratchetSession
        var bobSession = bobEstablished.ratchetSession

        let m1 = try aliceSession.encryptText("Hello Bob! 你好，混合后量子世界 🔐")
        let d1 = try bobSession.decryptText(m1)
        #expect(d1 == "Hello Bob! 你好，混合后量子世界 🔐")

        let m2 = try bobSession.encryptText("Hello Alice, bidirectional confirmed.")
        let d2 = try aliceSession.decryptText(m2)
        #expect(d2 == "Hello Alice, bidirectional confirmed.")
    }

    @Test func rejectsUnsupportedProtocolVersionAndRoomMismatch() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let initiator = try HandshakeInitiator(roomId: "room-a", localIdentity: alice)

        #expect(throws: CryptoProtocolError.roomIdMismatch) {
            _ = try HandshakeResponder.respond(
                to: initiator.initMessage,
                expectedRoomId: "room-b",
                localIdentity: bob
            )
        }

        let badVersion = HandshakeInit(
            version: 99,
            roomId: initiator.initMessage.roomId,
            senderPeerId: initiator.initMessage.senderPeerId,
            senderIdentityPublicKey: initiator.initMessage.senderIdentityPublicKey,
            ephemeralXWingPublicKey: initiator.initMessage.ephemeralXWingPublicKey,
            nonce: initiator.initMessage.nonce,
            signature: initiator.initMessage.signature
        )
        #expect(throws: CryptoProtocolError.unsupportedProtocolVersion(99)) {
            _ = try HandshakeResponder.respond(
                to: badVersion,
                expectedRoomId: "room-a",
                localIdentity: bob
            )
        }
    }
}
