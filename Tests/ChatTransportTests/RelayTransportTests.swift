import ChatTransport
import Foundation
import RelayServerLib
import RelayWireContract
import Testing

actor TransportEventCollector {
    private var events: [TransportEvent] = []
    private var waiters: [(id: UUID, predicate: @Sendable (TransportEvent) -> Bool, continuation: CheckedContinuation<TransportEvent, Error>)] = []

    func record(_ event: TransportEvent) {
        for idx in waiters.indices {
            if waiters[idx].predicate(event) {
                let matched = waiters.remove(at: idx)
                matched.continuation.resume(returning: event)
                return
            }
        }
        events.append(event)
    }

    func waitFor(
        timeoutSeconds: Double = 3.0,
        matching predicate: @escaping @Sendable (TransportEvent) -> Bool
    ) async throws -> TransportEvent {
        if let idx = events.firstIndex(where: predicate) {
            return events.remove(at: idx)
        }
        let id = UUID()
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(timeoutSeconds))
            await self?.timeout(id: id)
        }
        defer { timeoutTask.cancel() }
        return try await withCheckedThrowingContinuation { continuation in
            waiters.append((id, predicate, continuation))
        }
    }

    private func timeout(id: UUID) {
        if let idx = waiters.firstIndex(where: { $0.id == id }) {
            let waiter = waiters.remove(at: idx)
            waiter.continuation.resume(throwing: TransportTestTimeout())
        }
    }
}

struct TransportTestTimeout: Error {}

@Suite("RelayWebSocketTransport Integration")
struct RelayTransportTests {
    @Test func bidirectionalOpaqueBinaryExchangeOverRealRelayServer() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server.start()
        defer { Task { await server.stop() } }

        let url = URL(string: "ws://127.0.0.1:\(port)")!
        let alice = RelayWebSocketTransport(relayURL: url)
        let bob = RelayWebSocketTransport(relayURL: url)
        let aliceCollector = TransportEventCollector()
        let bobCollector = TransportEventCollector()

        let t1 = Task { for await ev in alice.events { await aliceCollector.record(ev) } }
        let t2 = Task { for await ev in bob.events { await bobCollector.record(ev) } }
        defer {
            t1.cancel()
            t2.cancel()
            Task {
                await alice.stop()
                await bob.stop()
            }
        }

        try await alice.start(roomId: "room-tr", localPeerId: "alice")
        try await bob.start(roomId: "room-tr", localPeerId: "bob")

        _ = try await bobCollector.waitFor {
            if case .peersUpdated(let peers) = $0 { return peers.contains("alice") && peers.contains("bob") }
            return false
        }

        let binaryPayload = Data((0..<512).map { UInt8(($0 * 7) & 0xFF) })
        try await alice.send(TransportFrame(
            roomId: "room-tr",
            fromPeerId: "alice",
            toPeerId: "bob",
            kind: .chat,
            payload: binaryPayload
        ))

        let received = try await bobCollector.waitFor {
            if case .frameReceived = $0 { return true }
            return false
        }
        guard case .frameReceived(let frame) = received else {
            Issue.record("Expected frameReceived")
            return
        }
        #expect(frame.fromPeerId == "alice")
        #expect(frame.toPeerId == "bob")
        #expect(frame.kind == .chat)
        #expect(frame.payload == binaryPayload)
    }

    @Test func rejectsOversizedOutboundFrame() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server.start()
        defer { Task { await server.stop() } }

        let url = URL(string: "ws://127.0.0.1:\(port)")!
        let alice = RelayWebSocketTransport(relayURL: url)
        defer { Task { await alice.stop() } }

        try await alice.start(roomId: "room-big", localPeerId: "alice")

        let hugePayload = Data(repeating: 0x55, count: 60_000) // Base64 > 80 KB > 64 KB cap.
        do {
            try await alice.send(TransportFrame(
                roomId: "room-big",
                fromPeerId: "alice",
                toPeerId: "bob",
                kind: .chat,
                payload: hugePayload
            ))
            Issue.record("Expected frameTooLarge error")
        } catch let error as TransportError {
            if case .frameTooLarge = error {
                // Expected.
            } else {
                Issue.record("Unexpected TransportError: \(error)")
            }
        }
    }

    @Test func reconnectsAutomaticallyAfterRelayRestart() async throws {
        let server1 = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server1.start()

        let url = URL(string: "ws://127.0.0.1:\(port)")!
        let alice = RelayWebSocketTransport(relayURL: url, maxReconnectDelaySeconds: 0.5)
        let collector = TransportEventCollector()
        let task = Task { for await ev in alice.events { await collector.record(ev) } }
        defer {
            task.cancel()
            Task { await alice.stop() }
        }

        try await alice.start(roomId: "room-reconn", localPeerId: "alice")
        _ = try await collector.waitFor { $0 == .connected(.relayFallback) }

        // Stop server -> client emits disconnected.
        await server1.stop()
        _ = try await collector.waitFor {
            if case .disconnected(.relayFallback, _) = $0 { return true }
            return false
        }

        // Start replacement server on same port -> client reconnects automatically.
        let server2 = RelayServer(config: RelayServerConfig(port: port))
        _ = try await server2.start()
        defer { Task { await server2.stop() } }

        _ = try await collector.waitFor(timeoutSeconds: 3.0) { $0 == .connected(.relayFallback) }
        _ = try await collector.waitFor(timeoutSeconds: 3.0) {
            if case .peersUpdated(let peers) = $0 { return peers.contains("alice") }
            return false
        }
    }
}
