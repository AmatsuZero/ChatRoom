import ChatCryptoCore
import Foundation
import Testing

@Suite("Fixed-Length Padding & Symmetric Ratchet")
struct RatchetAndPaddingTests {
    @Test func fixedLengthPaddingAlignsToThreeBucketsAndRejectsOversized() throws {
        let empty = try FixedLengthPadding.pad(Data())
        #expect(empty.count == 256)
        #expect(try FixedLengthPadding.unpad(empty) == Data())

        let short = try FixedLengthPadding.pad(Data("hi".utf8))
        #expect(short.count == 256)
        #expect(try FixedLengthPadding.unpad(short) == Data("hi".utf8))

        let exact254 = try FixedLengthPadding.pad(Data(repeating: 0x41, count: 254))
        #expect(exact254.count == 256)

        let medium255 = try FixedLengthPadding.pad(Data(repeating: 0x42, count: 255))
        #expect(medium255.count == 1024)

        let large1023 = try FixedLengthPadding.pad(Data(repeating: 0x43, count: 1023))
        #expect(large1023.count == 4096)

        let max4094 = try FixedLengthPadding.pad(Data(repeating: 0x44, count: 4094))
        #expect(max4094.count == 4096)
        #expect(try FixedLengthPadding.unpad(max4094).count == 4094)

        #expect(throws: CryptoProtocolError.payloadTooLarge(actual: 4095, maxAllowed: 4094)) {
            _ = try FixedLengthPadding.pad(Data(repeating: 0x45, count: 4095))
        }
    }

    @Test func outOfOrderDeliveryWithinWindowWorksAndDestroyedSessionRejects() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let initiator = try HandshakeInitiator(roomId: "room-ooo", localIdentity: alice)
        let (resp, bobEst) = try HandshakeResponder.respond(
            to: initiator.initMessage,
            expectedRoomId: "room-ooo",
            localIdentity: bob
        )
        let aliceEst = try initiator.complete(with: resp)

        var aliceSession = aliceEst.ratchetSession
        var bobSession = bobEst.ratchetSession

        let f0 = try aliceSession.encryptText("msg-0")
        let f1 = try aliceSession.encryptText("msg-1")
        let f2 = try aliceSession.encryptText("msg-2")

        // Deliver out of order: f2 -> f0 -> f1.
        #expect(try bobSession.decryptText(f2) == "msg-2")
        #expect(try bobSession.decryptText(f0) == "msg-0")
        #expect(try bobSession.decryptText(f1) == "msg-1")

        // Replaying any of them must fail.
        #expect(throws: CryptoProtocolError.replayedSequence(0)) {
            _ = try bobSession.decryptText(f0)
        }
        #expect(throws: CryptoProtocolError.replayedSequence(2)) {
            _ = try bobSession.decryptText(f2)
        }

        // Destroyed session rejects further encrypt/decrypt.
        aliceSession.destroy()
        #expect(aliceSession.isDestroyed)
        #expect(throws: CryptoProtocolError.sessionDestroyed) {
            _ = try aliceSession.encryptText("after destroy")
        }
    }
}
