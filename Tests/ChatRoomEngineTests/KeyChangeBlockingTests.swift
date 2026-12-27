import ChatCryptoCore
import ChatRoomEngine
import ChatTransport
import Foundation
import RelayServerLib
import RelayWireContract
import Testing

@Suite("ChatRoomEngine Key-Change Hard Blocking")
struct KeyChangeBlockingTests {
    @Test func pinnedKeyMismatchHardBlocksMessagingUntilExplicitReverify() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let sharedAliceKeys = InMemoryKeyStore()
        let sharedAliceTrust = InMemoryTrustStore()
        let sharedBobKeys = InMemoryKeyStore()
        let sharedBobTrust = InMemoryTrustStore()

        // Step 1: Honest session -> Alice and Bob verify and pin each other's public keys.
        let alice1 = try makeRelayOnlyEngine(profile: "alice", relayURL: url, keyStore: sharedAliceKeys, trustStore: sharedAliceTrust)
        let bob1 = try makeRelayOnlyEngine(profile: "bob", relayURL: url, keyStore: sharedBobKeys, trustStore: sharedBobTrust)
        let aliceId = await alice1.localIdentitySummary().peerId
        let bobId = await bob1.localIdentitySummary().peerId

        let evA1 = EngineEventCollector()
        let evB1 = EngineEventCollector()
        let tA1 = Task { for await ev in alice1.events { await evA1.record(ev) } }
        let tB1 = Task { for await ev in bob1.events { await evB1.record(ev) } }

        try await alice1.joinRoom(roomId: "room-pin", displayName: "Alice")
        try await bob1.joinRoom(roomId: "room-pin", displayName: "Bob")

        _ = try await evA1.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await evB1.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }

        // Verify Safety Numbers match and pin both peers!
        let snapA1 = await alice1.snapshot()
        let snapB1 = await bob1.snapshot()
        let safetyA = try #require(snapA1.peers.first(where: { $0.peerId == bobId })?.safetyNumber)
        let safetyB = try #require(snapB1.peers.first(where: { $0.peerId == aliceId })?.safetyNumber)
        #expect(safetyA == safetyB)

        try await alice1.verifyPeer(bobId)
        try await bob1.verifyPeer(aliceId)

        await alice1.leaveRoom()
        await bob1.leaveRoom()
        tA1.cancel(); tB1.cancel()

        // Step 2: Enable active MITM key substitution on RelayServer and reconnect.
        let mitm = try AdversarialMitmRewriter()
        await server.setMitmRewriter(mitm.makeRewriterClosure())
        await server.setAdversarialConfig(AdversarialConfig(mitmKeySubstitutionEnabled: true))

        let alice2 = try makeRelayOnlyEngine(profile: "alice", relayURL: url, keyStore: sharedAliceKeys, trustStore: sharedAliceTrust)
        let bob2 = try makeRelayOnlyEngine(profile: "bob", relayURL: url, keyStore: sharedBobKeys, trustStore: sharedBobTrust)
        let evA2 = EngineEventCollector()
        let evB2 = EngineEventCollector()
        let tA2 = Task { for await ev in alice2.events { await evA2.record(ev) } }
        let tB2 = Task { for await ev in bob2.events { await evB2.record(ev) } }
        defer {
            tA2.cancel(); tB2.cancel()
            Task {
                await alice2.destroySession()
                await bob2.destroySession()
            }
        }

        try await alice2.joinRoom(roomId: "room-pin", displayName: "Alice")
        try await bob2.joinRoom(roomId: "room-pin", displayName: "Bob")

        // Whichever side is Responder receives the MITM-substituted HandshakeInit first and MUST hard-block!
        let responderEngine = (aliceId < bobId) ? bob2 : alice2
        let responderEvents = (aliceId < bobId) ? evB2 : evA2
        let initiatorId = (aliceId < bobId) ? aliceId : bobId

        let alert = try await responderEvents.waitFor {
            if case .securityAlert(.keyChangedBlocked(let peerId, _, _)) = $0 {
                return peerId == initiatorId
            }
            return false
        }
        guard case .securityAlert(.keyChangedBlocked(let blockedPeer, let expected, let observed)) = alert else {
            Issue.record("Expected keyChangedBlocked alert")
            return
        }
        #expect(blockedPeer == initiatorId)
        #expect(expected != observed)

        // Attempting to send while blocked MUST block that peer and deliver to 0 recipients!
        _ = try await responderEngine.sendMessage("This must NOT be sent to MITM")
        let sentEv = try await responderEvents.waitFor {
            if case .messageSent = $0 { return true }
            return false
        }
        guard case .messageSent(_, let recipientCount, let blockedPeerIds) = sentEv else {
            Issue.record("Expected messageSent")
            return
        }
        #expect(recipientCount == 0)
        #expect(blockedPeerIds == [initiatorId])

        // Step 3: Turn off MITM, simulate legitimate new key acceptance via acceptChangedKeyAndReverify.
        await server.setAdversarialConfig(AdversarialConfig())
        // Re-verify still transitions trustState out of .keyChanged (pinning the observed key) & re-initiates.
        try await responderEngine.acceptChangedKeyAndReverify(initiatorId)
        let afterReverify = await responderEngine.snapshot()
        let peerSummary = try #require(afterReverify.peers.first(where: { $0.peerId == initiatorId }))
        if case .verified = peerSummary.trustState {
            // Expected: trust state moved to verified for the explicitly accepted key.
        } else {
            Issue.record("Expected .verified after acceptChangedKeyAndReverify, got \(peerSummary.trustState)")
        }
    }
}
