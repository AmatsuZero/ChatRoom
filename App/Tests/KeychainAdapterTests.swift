import ChatCryptoCore
import ChatRoomApp
import Foundation
import Testing

@Suite("Apple Keychain Adapters & Profile Isolation")
struct KeychainAdapterTests {
    @Test func keychainKeyStoreIsolatesAliceAndBobProfiles() throws {
        let testService = "com.chatroom.tests.identity.\(UUID().uuidString)"
        let store = KeychainKeyStore(service: testService)
        defer {
            try? store.deleteIdentity(profile: "alice")
            try? store.deleteIdentity(profile: "bob")
        }

        let alice = try IdentityKeyPair.generate()
        let bob = try IdentityKeyPair.generate()

        #expect(try store.loadIdentity(profile: "alice") == nil)

        try store.saveIdentity(alice, profile: "alice")
        try store.saveIdentity(bob, profile: "bob")

        let loadedAlice = try #require(try store.loadIdentity(profile: "alice"))
        let loadedBob = try #require(try store.loadIdentity(profile: "bob"))

        #expect(loadedAlice.peerId == alice.peerId)
        #expect(loadedBob.peerId == bob.peerId)
        #expect(loadedAlice.peerId != loadedBob.peerId)

        // Deleting alice must leave bob intact.
        try store.deleteIdentity(profile: "alice")
        #expect(try store.loadIdentity(profile: "alice") == nil)
        #expect(try store.loadIdentity(profile: "bob")?.peerId == bob.peerId)
    }

    @Test func keychainTrustStorePinsDetectsKeyChangeAndIsolatesProfiles() throws {
        let testService = "com.chatroom.tests.trust.\(UUID().uuidString)"
        let store = KeychainTrustStore(service: testService)
        let bob1 = try IdentityKeyPair.generate()
        let bobImpostor = try IdentityKeyPair.generate()
        let targetPeerId = bob1.peerId

        defer {
            try? store.removePin(for: targetPeerId, profile: "alice")
            try? store.removePin(for: targetPeerId, profile: "charlie")
        }

        // Initially unverified.
        let initial = try store.trustState(for: targetPeerId, observedPublicKey: bob1.publicKey, profile: "alice")
        #expect(initial == .unverified(fingerprint: bob1.fingerprint))

        // Pin for alice -> verified for alice, still unverified for charlie!
        try store.pinVerifiedPeer(targetPeerId, publicKey: bob1.publicKey, profile: "alice")
        let afterPinAlice = try store.trustState(for: targetPeerId, observedPublicKey: bob1.publicKey, profile: "alice")
        if case .verified(let fp, _) = afterPinAlice {
            #expect(fp == bob1.fingerprint)
        } else {
            Issue.record("Expected .verified for alice, got \(afterPinAlice)")
        }

        let charlieView = try store.trustState(for: targetPeerId, observedPublicKey: bob1.publicKey, profile: "charlie")
        #expect(charlieView == .unverified(fingerprint: bob1.fingerprint))

        // Impostor key presented to alice -> .keyChanged!
        let changed = try store.trustState(for: targetPeerId, observedPublicKey: bobImpostor.publicKey, profile: "alice")
        #expect(changed == .keyChanged(
            expectedFingerprint: bob1.fingerprint,
            observedFingerprint: bobImpostor.fingerprint
        ))

        // Removing pin returns to unverified.
        try store.removePin(for: targetPeerId, profile: "alice")
        let reset = try store.trustState(for: targetPeerId, observedPublicKey: bob1.publicKey, profile: "alice")
        #expect(reset == .unverified(fingerprint: bob1.fingerprint))
    }
}
