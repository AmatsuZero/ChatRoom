import ChatCryptoCore
import ChatTransport
import Foundation
import RelayWireContract

public actor ChatRoomEngine {
    public nonisolated let events: AsyncStream<ChatEngineEvent>
    private let eventContinuation: AsyncStream<ChatEngineEvent>.Continuation

    public nonisolated let snoopEvents: AsyncStream<SnoopAuditRecord>
    private let snoopContinuation: AsyncStream<SnoopAuditRecord>.Continuation

    public private(set) var config: ChatRoomConfig
    private let keyStore: any KeyStore
    private let trustStore: any TrustStore
    private let transportFactory: @Sendable (ChatRoomConfig) -> any TransportAdapter
    private let identity: IdentityKeyPair

    private var activeRoomId: String?
    private var localDisplayName: String?
    private var transport: (any TransportAdapter)?
    private var transportListenerTask: Task<Void, Never>?
    private var expirationSweepTask: Task<Void, Never>?

    private var coordinator = PairwiseSessionCoordinator()
    private var messageStore = EphemeralMessageStore()

    public init(
        config: ChatRoomConfig,
        keyStore: any KeyStore = InMemoryKeyStore(),
        trustStore: any TrustStore = InMemoryTrustStore(),
        transportFactory: @escaping @Sendable (ChatRoomConfig) -> any TransportAdapter = ChatRoomEngine.defaultTransportFactory
    ) throws {
        self.config = config
        self.keyStore = keyStore
        self.trustStore = trustStore
        self.transportFactory = transportFactory

        if let loaded = try keyStore.loadIdentity(profile: config.profile) {
            self.identity = loaded
        } else {
            let generated = try IdentityKeyPair.generate()
            try keyStore.saveIdentity(generated, profile: config.profile)
            self.identity = generated
        }

        var evCont: AsyncStream<ChatEngineEvent>.Continuation!
        self.events = AsyncStream { evCont = $0 }
        self.eventContinuation = evCont

        var snoopCont: AsyncStream<SnoopAuditRecord>.Continuation!
        self.snoopEvents = AsyncStream { snoopCont = $0 }
        self.snoopContinuation = snoopCont
    }

    public static func defaultTransportFactory(_ config: ChatRoomConfig) -> any TransportAdapter {
        let lan: (any TransportAdapter)? = config.enableLanDirect ? LanDirectTransport(enableBonjour: true) : nil
        let relay: (any TransportAdapter)? = config.relayURL.map { RelayWebSocketTransport(relayURL: $0) }
        return HybridTransportRouter(lanAdapter: lan, relayAdapter: relay)
    }

    public func localIdentitySummary() -> (peerId: String, fingerprint: String) {
        (identity.peerId, identity.publicKey.fingerprint)
    }

    public func localIdentityPublicKey() -> IdentityPublicKey {
        identity.publicKey
    }

    public func updateEphemeralTTL(_ ttlSeconds: TimeInterval?) {
        config = ChatRoomConfig(
            profile: config.profile,
            relayURL: config.relayURL,
            enableLanDirect: config.enableLanDirect,
            ephemeralTTLSeconds: ttlSeconds
        )
        restartExpirationSweepIfNeeded()
    }

    public func joinRoom(roomId: String, displayName: String) async throws {
        guard activeRoomId == nil else {
            throw ChatEngineError.alreadyInRoom
        }
        let adapter = transportFactory(config)
        self.transport = adapter
        self.activeRoomId = roomId
        self.localDisplayName = displayName

        let listenTask = Task { [weak self] in
            for await event in adapter.events {
                await self?.handleTransportEvent(event)
            }
        }
        self.transportListenerTask = listenTask

        do {
            try await adapter.start(roomId: roomId, localPeerId: identity.peerId)
        } catch {
            listenTask.cancel()
            self.transportListenerTask = nil
            self.transport = nil
            self.activeRoomId = nil
            throw error
        }

        restartExpirationSweepIfNeeded()
        eventContinuation.yield(.roomJoined(roomId: roomId, localPeerId: identity.peerId))
    }

    public func leaveRoom() async {
        guard let roomId = activeRoomId else { return }
        await teardownActiveRoom()
        eventContinuation.yield(.roomLeft(roomId: roomId))
    }

    @discardableResult
    public func sendMessage(_ text: String) async throws -> ChatMessage {
        guard let roomId = activeRoomId, let transport else {
            throw ChatEngineError.notInRoom
        }
        guard !text.isEmpty else {
            throw ChatEngineError.emptyMessage
        }

        let payload = Data(text.utf8)
        let (packets, blocked) = try coordinator.encryptForReadyPeers(payload: payload, payloadType: .text)

        for packet in packets {
            try await transport.send(TransportFrame(
                roomId: roomId,
                fromPeerId: identity.peerId,
                toPeerId: packet.toPeerId,
                kind: .chat,
                payload: packet.wireBytes
            ))
        }

        let now = Date()
        let expiresAt = config.ephemeralTTLSeconds.map { now.addingTimeInterval($0) }
        let message = ChatMessage(
            roomId: roomId,
            senderPeerId: identity.peerId,
            text: text,
            sentAt: now,
            expiresAt: expiresAt,
            isOutgoing: true
        )
        messageStore.append(message)
        eventContinuation.yield(.messageSent(message, recipientCount: packets.count, blockedPeerIds: blocked))
        return message
    }

    public func verifyPeer(_ peerId: String) async throws {
        let updated = try coordinator.verifyPeer(peerId, trustStore: trustStore, profile: config.profile)
        eventContinuation.yield(.peerUpdated(updated))
    }

    public func acceptChangedKeyAndReverify(_ peerId: String) async throws {
        guard let roomId = activeRoomId, let transport else {
            throw ChatEngineError.notInRoom
        }
        let (updated, initBytes) = try coordinator.acceptChangedKeyAndReverify(
            peerId,
            roomId: roomId,
            localIdentity: identity,
            trustStore: trustStore,
            profile: config.profile
        )
        eventContinuation.yield(.peerUpdated(updated))
        if let initBytes {
            try await transport.send(TransportFrame(
                roomId: roomId,
                fromPeerId: identity.peerId,
                toPeerId: peerId,
                kind: .handshake,
                payload: initBytes
            ))
        }
    }

    public func sendRelayAdminConfig(_ adminConfig: AdversarialConfig) async throws {
        guard let transport else { throw ChatEngineError.notInRoom }
        try await transport.sendAdminConfig(adminConfig)
    }

    public func destroySession() async {
        await teardownActiveRoom()
        eventContinuation.yield(.sessionDestroyed)
    }

    public func snapshot() -> (peers: [PeerSessionSummary], messages: [ChatMessage]) {
        messageStore.purgeExpired()
        return (coordinator.allSummaries(), messageStore.snapshot())
    }

    // MARK: - Internal Transport Event Handling

    private func handleTransportEvent(_ event: TransportEvent) async {
        guard let roomId = activeRoomId else { return }

        switch event {
        case .peersUpdated(let peerIds):
            let remoteOnly = Set(peerIds.filter { $0 != identity.peerId })
            do {
                let (departed, outboundInits, summaries) = try coordinator.syncPeers(
                    remotePeerIds: remoteOnly,
                    localIdentity: identity,
                    roomId: roomId
                )
                for peerId in departed {
                    eventContinuation.yield(.peerLeft(peerId: peerId))
                }
                for summary in summaries {
                    eventContinuation.yield(.peerUpdated(summary))
                }
                for initPacket in outboundInits {
                    try? await transport?.send(TransportFrame(
                        roomId: roomId,
                        fromPeerId: identity.peerId,
                        toPeerId: initPacket.toPeerId,
                        kind: .handshake,
                        payload: initPacket.payload
                    ))
                }
            } catch {
                // Handshake init creation failure is non-fatal to loop.
            }

        case .routeChanged(let peerId, let route):
            if let summary = coordinator.updateRoute(peerId: peerId, route: route) {
                eventContinuation.yield(.peerUpdated(summary))
            }

        case .frameReceived(let frame):
            guard frame.roomId == roomId, frame.fromPeerId != identity.peerId else { return }
            switch frame.kind {
            case .handshake:
                await handleIncomingHandshake(frame, roomId: roomId)
            case .chat, .control:
                handleIncomingChat(frame, roomId: roomId)
            case .callSignal:
                break
            }

        case .snoopObserved(let record):
            snoopContinuation.yield(record)

        case .connected, .disconnected, .serverError:
            break
        }
    }

    private func handleIncomingHandshake(_ frame: TransportFrame, roomId: String) async {
        let outcome = coordinator.handleHandshakeFrame(
            fromPeerId: frame.fromPeerId,
            payload: frame.payload,
            roomId: roomId,
            localIdentity: identity,
            trustStore: trustStore,
            profile: config.profile
        )

        switch outcome {
        case .ignored:
            break
        case .invalidSignature:
            eventContinuation.yield(.securityAlert(.invalidHandshakeSignature(peerId: frame.fromPeerId)))
        case .blockedKeyChanged(let summary, let expected, let observed):
            eventContinuation.yield(.peerUpdated(summary))
            eventContinuation.yield(.securityAlert(.keyChangedBlocked(
                peerId: frame.fromPeerId,
                expected: expected,
                observed: observed
            )))
        case .established(let summary, let outboundResponseBytes):
            if let responseBytes = outboundResponseBytes {
                try? await transport?.send(TransportFrame(
                    roomId: roomId,
                    fromPeerId: identity.peerId,
                    toPeerId: frame.fromPeerId,
                    kind: .handshake,
                    payload: responseBytes
                ))
            }
            eventContinuation.yield(.peerUpdated(summary))
            // Send our displayName over the freshly established E2EE ratchet so even nicknames stay private.
            if let name = localDisplayName,
               let ctrlBytes = try? JSONEncoder().encode(EncryptedControlPayload.displayName(name)),
               let wireBytes = try? coordinator.encryptForSinglePeer(
                peerId: frame.fromPeerId,
                payload: ctrlBytes,
                payloadType: .control
               )
            {
                try? await transport?.send(TransportFrame(
                    roomId: roomId,
                    fromPeerId: identity.peerId,
                    toPeerId: frame.fromPeerId,
                    kind: .control,
                    payload: wireBytes
                ))
            }
        }
    }

    private func handleIncomingChat(_ frame: TransportFrame, roomId: String) {
        let outcome = coordinator.decryptChatFrame(fromPeerId: frame.fromPeerId, wireBytes: frame.payload)

        switch outcome {
        case .plaintext(let data, let payloadType):
            switch payloadType {
            case .text:
                guard let text = String(data: data, encoding: .utf8) else {
                    eventContinuation.yield(.securityAlert(.tamperedOrInvalidMessage(peerId: frame.fromPeerId)))
                    return
                }
                let now = Date()
                let expiresAt = config.ephemeralTTLSeconds.map { now.addingTimeInterval($0) }
                let message = ChatMessage(
                    roomId: roomId,
                    senderPeerId: frame.fromPeerId,
                    text: text,
                    sentAt: now,
                    expiresAt: expiresAt,
                    isOutgoing: false
                )
                messageStore.append(message)
                eventContinuation.yield(.messageReceived(message))
            case .control:
                if let control = try? JSONDecoder().decode(EncryptedControlPayload.self, from: data),
                   case .displayName(let name) = control,
                   let summary = coordinator.updateDisplayName(peerId: frame.fromPeerId, displayName: name)
                {
                    eventContinuation.yield(.peerUpdated(summary))
                }
            case .callSignal:
                // Reserved for V2 real-time voice/call signaling.
                break
            }
        case .blockedKeyChanged(let expected, let observed):
            eventContinuation.yield(.securityAlert(.keyChangedBlocked(
                peerId: frame.fromPeerId,
                expected: expected,
                observed: observed
            )))
        case .replayed(let sequence):
            eventContinuation.yield(.securityAlert(.replayedMessageDropped(
                peerId: frame.fromPeerId,
                sequence: sequence
            )))
        case .tamperedOrInvalid:
            eventContinuation.yield(.securityAlert(.tamperedOrInvalidMessage(peerId: frame.fromPeerId)))
        }
    }

    private func teardownActiveRoom() async {
        expirationSweepTask?.cancel()
        expirationSweepTask = nil
        transportListenerTask?.cancel()
        transportListenerTask = nil
        if let transport {
            await transport.stop()
        }
        self.transport = nil
        self.activeRoomId = nil
        self.localDisplayName = nil
        coordinator.destroyAll()
        messageStore.wipeAll()
    }

    private func restartExpirationSweepIfNeeded() {
        expirationSweepTask?.cancel()
        expirationSweepTask = nil
        guard activeRoomId != nil, config.ephemeralTTLSeconds != nil else { return }

        expirationSweepTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else { break }
                await self?.purgeExpiredMessages()
            }
        }
    }

    private func purgeExpiredMessages() {
        _ = messageStore.purgeExpired()
    }
}
