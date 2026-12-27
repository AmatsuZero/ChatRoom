import ChatCryptoCore
import ChatRoomEngine
import ChatTransport
import Foundation
import RelayServerLib
import Testing

actor EngineEventCollector {
    private var events: [ChatEngineEvent] = []
    private var waiters: [(id: UUID, predicate: @Sendable (ChatEngineEvent) -> Bool, cont: CheckedContinuation<ChatEngineEvent, Error>)] = []

    func record(_ event: ChatEngineEvent) {
        for idx in waiters.indices {
            if waiters[idx].predicate(event) {
                let waiter = waiters.remove(at: idx)
                waiter.cont.resume(returning: event)
                return
            }
        }
        events.append(event)
    }

    func waitFor(
        timeoutSeconds: Double = 5.0,
        matching predicate: @escaping @Sendable (ChatEngineEvent) -> Bool
    ) async throws -> ChatEngineEvent {
        if let idx = events.firstIndex(where: predicate) {
            return events.remove(at: idx)
        }
        let id = UUID()
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(timeoutSeconds))
            await self?.timeout(id: id)
        }
        defer { timeoutTask.cancel() }
        return try await withCheckedThrowingContinuation { cont in
            waiters.append((id, predicate, cont))
        }
    }

    func drainAll() -> [ChatEngineEvent] {
        let copy = events
        events.removeAll()
        return copy
    }

    private func timeout(id: UUID) {
        if let idx = waiters.firstIndex(where: { $0.id == id }) {
            let waiter = waiters.remove(at: idx)
            waiter.cont.resume(throwing: EngineTestTimeout())
        }
    }
}

struct EngineTestTimeout: Error {}

func makeRelayOnlyEngine(
    profile: String,
    relayURL: URL,
    keyStore: any KeyStore = InMemoryKeyStore(),
    trustStore: any TrustStore = InMemoryTrustStore(),
    ephemeralTTL: TimeInterval? = nil
) throws -> ChatRoomEngine {
    let config = ChatRoomConfig(
        profile: profile,
        relayURL: relayURL,
        enableLanDirect: false,
        ephemeralTTLSeconds: ephemeralTTL
    )
    return try ChatRoomEngine(
        config: config,
        keyStore: keyStore,
        trustStore: trustStore,
        transportFactory: { cfg in
            RelayWebSocketTransport(relayURL: cfg.relayURL!)
        }
    )
}

@Suite("ChatRoomEngine Multi-Peer Lifecycle & Destruction")
struct RoomLifecycleTests {
    @Test func threePeersCompleteDeterministicHandshakesAndIsolateLateJoinersAndDepartures() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let alice = try makeRelayOnlyEngine(profile: "alice", relayURL: url)
        let bob = try makeRelayOnlyEngine(profile: "bob", relayURL: url)
        let charlie = try makeRelayOnlyEngine(profile: "charlie", relayURL: url)

        let aliceId = await alice.localIdentitySummary().peerId
        let bobId = await bob.localIdentitySummary().peerId
        let charlieId = await charlie.localIdentitySummary().peerId

        let aliceEvents = EngineEventCollector()
        let bobEvents = EngineEventCollector()
        let charlieEvents = EngineEventCollector()

        let tA = Task { for await ev in alice.events { await aliceEvents.record(ev) } }
        let tB = Task { for await ev in bob.events { await bobEvents.record(ev) } }
        let tC = Task { for await ev in charlie.events { await charlieEvents.record(ev) } }
        defer {
            tA.cancel(); tB.cancel(); tC.cancel()
            Task {
                await alice.destroySession()
                await bob.destroySession()
                await charlie.destroySession()
            }
        }

        try await alice.joinRoom(roomId: "room-3p", displayName: "Alice")
        try await bob.joinRoom(roomId: "room-3p", displayName: "Bob")

        // Wait for Alice <-> Bob pairwise hybrid PQ handshake.
        _ = try await aliceEvents.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await bobEvents.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }

        // Alice & Bob exchange 3 messages BEFORE Charlie joins.
        for idx in 1...3 {
            let sent = try await alice.sendMessage("History message #\(idx)")
            #expect(sent.text == "History message #\(idx)")
            _ = try await bobEvents.waitFor {
                if case .messageReceived(let msg) = $0 { return msg.text == "History message #\(idx)" }
                return false
            }
        }

        // Charlie joins late -> completes handshakes with both Alice and Bob, but receives ZERO history.
        try await charlie.joinRoom(roomId: "room-3p", displayName: "Charlie")
        _ = try await charlieEvents.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }
        _ = try await charlieEvents.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await aliceEvents.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == charlieId && s.handshakeReady }
            return false
        }

        let charlieSnapBefore = await charlie.snapshot()
        #expect(charlieSnapBefore.messages.isEmpty)

        // Live message #4 reaches both Bob and Charlie.
        _ = try await alice.sendMessage("Live message #4 for all three")
        _ = try await bobEvents.waitFor {
            if case .messageReceived(let msg) = $0 { return msg.text == "Live message #4 for all three" }
            return false
        }
        _ = try await charlieEvents.waitFor {
            if case .messageReceived(let msg) = $0 { return msg.text == "Live message #4 for all three" }
            return false
        }

        // Charlie leaves -> Alice receives peerLeft and wipes Charlie's ratchet session.
        await charlie.leaveRoom()
        _ = try await aliceEvents.waitFor {
            if case .peerLeft(let peerId) = $0 { return peerId == charlieId }
            return false
        }

        // Message #5 sent after Charlie leaves reaches Bob ONLY.
        _ = try await alice.sendMessage("Post-departure message #5")
        let sentEvent = try await aliceEvents.waitFor {
            if case .messageSent(let msg, _, _) = $0 { return msg.text == "Post-departure message #5" }
            return false
        }
        if case .messageSent(_, let count, _) = sentEvent {
            #expect(count == 1)
        }
        _ = try await bobEvents.waitFor {
            if case .messageReceived(let msg) = $0 { return msg.text == "Post-departure message #5" }
            return false
        }
        let charlieSnapAfter = await charlie.snapshot()
        #expect(charlieSnapAfter.messages.isEmpty)
        #expect(charlieSnapAfter.peers.isEmpty)

        // destroySession wipes all memory messages and active sessions on Alice.
        await alice.destroySession()
        let aliceDestroyed = await alice.snapshot()
        #expect(aliceDestroyed.messages.isEmpty)
        #expect(aliceDestroyed.peers.isEmpty)
    }

    @Test func ephemeralBurnAfterReadingPurgesExpiredMessages() async throws {
        var store = EphemeralMessageStore()
        let now = Date()
        store.append(ChatMessage(
            roomId: "r",
            senderPeerId: "alice",
            text: "burn me soon",
            sentAt: now,
            expiresAt: now.addingTimeInterval(0.05),
            isOutgoing: true
        ))
        #expect(store.snapshot(now: now).count == 1)
        let purged = store.purgeExpired(now: now.addingTimeInterval(0.1))
        #expect(purged == 1)
        #expect(store.snapshot(now: now.addingTimeInterval(0.1)).isEmpty)
    }
}
