import Foundation
import RelayWireContract

public actor HybridTransportRouter: TransportAdapter {
    public nonisolated let events: AsyncStream<TransportEvent>
    private let continuation: AsyncStream<TransportEvent>.Continuation

    private let lanAdapter: (any TransportAdapter)?
    private let relayAdapter: (any TransportAdapter)?

    private var directPeers: Set<String> = []
    private var relayPeers: Set<String> = []
    private var localPeerId: String?
    private var forwardTasks: [Task<Void, Never>] = []
    private var isStopped: Bool = true

    public init(
        lanAdapter: (any TransportAdapter)? = nil,
        relayAdapter: (any TransportAdapter)? = nil
    ) {
        self.lanAdapter = lanAdapter
        self.relayAdapter = relayAdapter
        var captured: AsyncStream<TransportEvent>.Continuation!
        self.events = AsyncStream { continuation in
            captured = continuation
        }
        self.continuation = captured
    }

    public func start(roomId: String, localPeerId: String) async throws {
        self.localPeerId = localPeerId
        self.isStopped = false
        self.directPeers.removeAll()
        self.relayPeers.removeAll()

        var startedAny = false
        var lastError: Error?

        if let lanAdapter {
            let task = Task { [weak self] in
                for await event in lanAdapter.events {
                    await self?.handleChildEvent(event, source: .lanDirect)
                }
            }
            forwardTasks.append(task)
            do {
                try await lanAdapter.start(roomId: roomId, localPeerId: localPeerId)
                startedAny = true
            } catch {
                lastError = error
            }
        }

        if let relayAdapter {
            let task = Task { [weak self] in
                for await event in relayAdapter.events {
                    await self?.handleChildEvent(event, source: .relayFallback)
                }
            }
            forwardTasks.append(task)
            do {
                try await relayAdapter.start(roomId: roomId, localPeerId: localPeerId)
                startedAny = true
            } catch {
                lastError = error
            }
        }

        if !startedAny {
            throw lastError ?? TransportError.noAvailableRoute
        }
    }

    public func stop() async {
        isStopped = true
        for task in forwardTasks {
            task.cancel()
        }
        forwardTasks.removeAll()
        directPeers.removeAll()
        relayPeers.removeAll()

        if let lanAdapter {
            await lanAdapter.stop()
        }
        if let relayAdapter {
            await relayAdapter.stop()
        }
    }

    public func send(_ frame: TransportFrame) async throws {
        guard !isStopped else { throw TransportError.notStarted }

        if let target = frame.toPeerId, directPeers.contains(target), let lanAdapter {
            do {
                try await lanAdapter.send(frame)
                return
            } catch {
                directPeers.remove(target)
                continuation.yield(.routeChanged(peerId: target, route: .relayFallback))
            }
        }

        if let relayAdapter {
            try await relayAdapter.send(frame)
            return
        }

        if let lanAdapter {
            try await lanAdapter.send(frame)
            return
        }

        throw TransportError.noAvailableRoute
    }

    public func sendAdminConfig(_ config: AdversarialConfig) async throws {
        guard let relayAdapter else {
            throw TransportError.noAvailableRoute
        }
        try await relayAdapter.sendAdminConfig(config)
    }

    public func route(for peerId: String) -> PeerRouteKind {
        directPeers.contains(peerId) ? .lanDirect : .relayFallback
    }

    // MARK: - Child Event Merging

    private func handleChildEvent(_ event: TransportEvent, source: PeerRouteKind) {
        guard !isStopped else { return }

        switch event {
        case .peersUpdated(let peers):
            let remoteOnly = Set(peers).subtracting(localPeerId.map { [$0] } ?? [])
            if source == .lanDirect {
                let added = remoteOnly.subtracting(directPeers)
                let removed = directPeers.subtracting(remoteOnly)
                directPeers = remoteOnly
                for peer in added {
                    continuation.yield(.routeChanged(peerId: peer, route: .lanDirect))
                }
                for peer in removed where relayPeers.contains(peer) {
                    continuation.yield(.routeChanged(peerId: peer, route: .relayFallback))
                }
            } else {
                let added = remoteOnly.subtracting(relayPeers)
                relayPeers = remoteOnly
                for peer in added where !directPeers.contains(peer) {
                    continuation.yield(.routeChanged(peerId: peer, route: .relayFallback))
                }
            }

            var merged = directPeers.union(relayPeers)
            if let localPeerId { merged.insert(localPeerId) }
            continuation.yield(.peersUpdated(Array(merged).sorted()))

        case .routeChanged(let peerId, let route):
            if route == .lanDirect {
                directPeers.insert(peerId)
            } else {
                directPeers.remove(peerId)
            }
            continuation.yield(.routeChanged(peerId: peerId, route: route))

        case .connected, .disconnected, .frameReceived, .snoopObserved, .serverError:
            continuation.yield(event)
        }
    }
}
