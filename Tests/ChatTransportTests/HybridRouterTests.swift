import ChatTransport
import Foundation
import RelayWireContract
import Testing

actor MockTransportAdapter: TransportAdapter {
    nonisolated let events: AsyncStream<TransportEvent>
    private let continuation: AsyncStream<TransportEvent>.Continuation

    private(set) var sentFrames: [TransportFrame] = []
    private(set) var lastAdminConfig: AdversarialConfig?
    private var shouldFailSend: Bool = false

    init() {
        var captured: AsyncStream<TransportEvent>.Continuation!
        self.events = AsyncStream { cont in captured = cont }
        self.continuation = captured
    }

    func setFailSend(_ fail: Bool) {
        shouldFailSend = fail
    }

    func emit(_ event: TransportEvent) {
        continuation.yield(event)
    }

    func start(roomId: String, localPeerId: String) async throws {}
    func stop() async {}

    func send(_ frame: TransportFrame) async throws {
        if shouldFailSend {
            throw TransportError.sendFailed("simulated LAN link drop")
        }
        sentFrames.append(frame)
    }

    func sendAdminConfig(_ config: AdversarialConfig) async throws {
        lastAdminConfig = config
    }
}

@Suite("HybridTransportRouter Routing & Automatic Fallback")
struct HybridRouterTests {
    @Test func prefersLanDirectWhenAvailableAndFallsBackToRelayOnFailure() async throws {
        let lan = MockTransportAdapter()
        let relay = MockTransportAdapter()
        let router = HybridTransportRouter(lanAdapter: lan, relayAdapter: relay)
        let collector = TransportEventCollector()
        let listenTask = Task { for await ev in router.events { await collector.record(ev) } }
        defer {
            listenTask.cancel()
            Task { await router.stop() }
        }

        try await router.start(roomId: "room-hyb", localPeerId: "alice")

        // Peer "bob" is discovered on BOTH LAN direct and Relay.
        await relay.emit(.peersUpdated(["alice", "bob"]))
        await lan.emit(.peersUpdated(["alice", "bob"]))

        _ = try await collector.waitFor {
            $0 == .routeChanged(peerId: "bob", route: .lanDirect)
        }
        #expect(await router.route(for: "bob") == .lanDirect)

        // Frame 1 -> goes over LAN direct, NOT relay.
        let f1 = TransportFrame(
            roomId: "room-hyb",
            fromPeerId: "alice",
            toPeerId: "bob",
            kind: .chat,
            payload: Data("via-lan".utf8)
        )
        try await router.send(f1)
        #expect(await lan.sentFrames.count == 1)
        #expect(await relay.sentFrames.count == 0)

        // Simulate LAN link drop -> router must immediately fall back to relay & emit .routeChanged.
        await lan.setFailSend(true)
        let f2 = TransportFrame(
            roomId: "room-hyb",
            fromPeerId: "alice",
            toPeerId: "bob",
            kind: .chat,
            payload: Data("via-relay-fallback".utf8)
        )
        try await router.send(f2)

        #expect(await relay.sentFrames.count == 1)
        #expect(await relay.sentFrames.first?.payload == Data("via-relay-fallback".utf8))
        #expect(await router.route(for: "bob") == .relayFallback)

        _ = try await collector.waitFor {
            $0 == .routeChanged(peerId: "bob", route: .relayFallback)
        }

        // AdminConfig forwards to relay adapter.
        let cfg = AdversarialConfig(snoopEnabled: true)
        try await router.sendAdminConfig(cfg)
        #expect(await relay.lastAdminConfig == cfg)
    }
}
