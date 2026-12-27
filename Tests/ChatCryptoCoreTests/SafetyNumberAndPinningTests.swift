import ChatCryptoCore
import Foundation
import Testing

@Suite("Safety Number & Key Pinning (V3 Crypto Layer)")
struct SafetyNumberAndPinningTests {
    @Test func safetyNumberIs60DigitsOrderIndependentAndDeterministic() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()

        let snAB = SafetyNumber.compute(local: alice.publicKey, remote: bob.publicKey)
        let snBA = SafetyNumber.compute(local: bob.publicKey, remote: alice.publicKey)

        #expect(snAB == snBA)
        #expect(snAB.digits.count == 60)
        #expect(snAB.digits.allSatisfy { $0.isNumber })
        #expect(snAB.grouped.split(separator: " ").count == 12)
        #expect(snAB.qrPayload == "chatroom:v1:sn:\(snAB.digits)")
    }

    @Test func mitmKeySubstitutionProducesDifferentSafetyNumbersOnBothEnds() throws {
        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()
        let mallory1 = try IdentityKeyPair.generate()
        let mallory2 = try IdentityKeyPair.generate()

        // Mallory sits in the middle: Alice pairs with Mallory1, Bob pairs with Mallory2.
        let aliceObserved = SafetyNumber.compute(local: alice.publicKey, remote: mallory1.publicKey)
        let bobObserved = SafetyNumber.compute(local: bob.publicKey, remote: mallory2.publicKey)
        let genuine = SafetyNumber.compute(local: alice.publicKey, remote: bob.publicKey)

        #expect(aliceObserved != bobObserved)
        #expect(aliceObserved != genuine)
        #expect(bobObserved != genuine)
    }

    @Test func pinnedKeyMismatchHardBlocksHandshake() throws {
        let alice = try IdentityKeyPair.generate()
        let bobOriginal = try IdentityKeyPair.generate()
        let bobImposter = try IdentityKeyPair.generate()
        let trustStore = InMemoryTrustStore()

        // Step 1: First handshake is unverified.
        let init1 = try HandshakeInitiator(roomId: "room-pin", localIdentity: alice)
        let (resp1, _) = try HandshakeResponder.respond(
            to: init1.initMessage,
            expectedRoomId: "room-pin",
            localIdentity: bobOriginal
        )
        let est1 = try init1.complete(with: resp1, trustStore: trustStore, profile: "alice")
        #expect(est1.trustState == .unverified(fingerprint: bobOriginal.fingerprint))

        // Step 2: Alice verifies and pins Bob's key.
        try trustStore.pinVerifiedPeer(bobOriginal.peerId, publicKey: bobOriginal.publicKey, profile: "alice")

        // Step 3: Subsequent legitimate handshake reports .verified.
        let init2 = try HandshakeInitiator(roomId: "room-pin", localIdentity: alice)
        let (resp2, _) = try HandshakeResponder.respond(
            to: init2.initMessage,
            expectedRoomId: "room-pin",
            localIdentity: bobOriginal
        )
        let est2 = try init2.complete(with: resp2, trustStore: trustStore, profile: "alice")
        if case .verified(let fp, _) = est2.trustState {
            #expect(fp == bobOriginal.fingerprint)
        } else {
            Issue.record("Expected verified trust state")
        }

        // Step 4: If the same peerId is observed with a different identity key, TrustStore returns .keyChanged
        // and HandshakeInitiator MUST throw .pinnedKeyMismatch.
        let trustCheck = try trustStore.trustState(
            for: bobOriginal.peerId,
            observedPublicKey: bobImposter.publicKey,
            profile: "alice"
        )
        #expect(
            trustCheck == .keyChanged(
                expectedFingerprint: bobOriginal.fingerprint,
                observedFingerprint: bobImposter.fingerprint
            )
        )

        // Simulate pinning bobImposter.peerId to bobOriginal's key to test initiator hard-block directly.
        try trustStore.pinVerifiedPeer(bobImposter.peerId, publicKey: bobOriginal.publicKey, profile: "alice")
        let init3 = try HandshakeInitiator(roomId: "room-pin", localIdentity: alice)
        let (resp3, _) = try HandshakeResponder.respond(
            to: init3.initMessage,
            expectedRoomId: "room-pin",
            localIdentity: bobImposter
        )
        #expect(
            throws: CryptoProtocolError.pinnedKeyMismatch(
                expected: bobOriginal.fingerprint,
                observed: bobImposter.fingerprint
            )
        ) {
            _ = try init3.complete(with: resp3, trustStore: trustStore, profile: "alice")
        }
    }
}
