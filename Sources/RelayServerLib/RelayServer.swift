import Foundation
import Network
import RelayWireContract

public struct RelayServerConfig: Sendable, Equatable {
    public let host: String
    public let port: UInt16
    public let enableSecurityLab: Bool
    public let snoopLogToStdout: Bool

    public init(
        host: String = "127.0.0.1",
        port: UInt16 = 8765,
        enableSecurityLab: Bool = false,
        snoopLogToStdout: Bool = false
    ) {
        self.host = host
        self.port = port
        self.enableSecurityLab = enableSecurityLab
        self.snoopLogToStdout = snoopLogToStdout
    }
}

public actor RelayServer {
    public let config: RelayServerConfig
    private let registry = RoomRegistry()
    private let interceptor: AdversarialInterceptor
    private let queue = DispatchQueue(label: "chatroom.relay.server", qos: .userInitiated)

    private var listener: NWListener?
    private var connections: [UUID: NWConnection] = [:]
    public private(set) var boundPort: UInt16?

    public init(config: RelayServerConfig = RelayServerConfig()) {
        self.config = config
        self.interceptor = AdversarialInterceptor(
            initialConfig: AdversarialConfig(snoopEnabled: config.snoopLogToStdout)
        )
    }

    @discardableResult
    public func start() async throws -> UInt16 {
        guard listener == nil else { throw RelayServerError.alreadyStarted }

        let wsOptions = NWProtocolWebSocket.Options()
        wsOptions.autoReplyPing = true
        wsOptions.maximumMessageSize = RelayEnvelope.maxFrameBytes

        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true
        parameters.defaultProtocolStack.applicationProtocols.insert(wsOptions, at: 0)

        let nwListener: NWListener
        do {
            if config.port == 0 {
                nwListener = try NWListener(using: parameters)
            } else if let nwPort = NWEndpoint.Port(rawValue: config.port) {
                nwListener = try NWListener(using: parameters, on: nwPort)
            } else {
                throw RelayServerError.failedToBind("Invalid port \(config.port)")
            }
        } catch let err as RelayServerError {
            throw err
        } catch {
            throw RelayServerError.failedToBind(error.localizedDescription)
        }

        self.listener = nwListener

        let readyPort: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let resumeGate = ResumeOnceGate()
            nwListener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let port = nwListener.port?.rawValue {
                        resumeGate.resume { continuation.resume(returning: port) }
                    } else {
                        resumeGate.resume {
                            continuation.resume(throwing: RelayServerError.failedToBind("Missing bound port"))
                        }
                    }
                case .failed(let error):
                    resumeGate.resume {
                        continuation.resume(throwing: RelayServerError.failedToBind(error.localizedDescription))
                    }
                case .cancelled:
                    resumeGate.resume {
                        continuation.resume(throwing: RelayServerError.failedToBind("Listener cancelled"))
                    }
                default:
                    break
                }
            }
            nwListener.newConnectionHandler = { [weak self] connection in
                guard let self else {
                    connection.cancel()
                    return
                }
                Task {
                    await self.acceptConnection(connection)
                }
            }
            nwListener.start(queue: self.queue)
        }

        self.boundPort = readyPort
        return readyPort
    }

    public func stop() async {
        listener?.stateUpdateHandler = nil
        listener?.newConnectionHandler = nil
        listener?.cancel()
        listener = nil
        boundPort = nil

        let active = connections
        connections.removeAll()
        for (connId, conn) in active {
            conn.cancel()
            _ = await registry.disconnect(connectionId: connId)
        }
    }

    // MARK: - In-Process Control & Audit API (for tests & SecurityDrillCLI)

    public func setAdversarialConfig(_ newConfig: AdversarialConfig) async {
        await interceptor.updateConfig(newConfig)
        if newConfig.replayLastChatFrame {
            await triggerReplay(roomId: nil)
        }
    }

    public func currentAdversarialConfig() async -> AdversarialConfig {
        await interceptor.currentConfig()
    }

    public func setMitmRewriter(_ rewriter: MitmFrameRewriter?) async {
        await interceptor.setMitmRewriter(rewriter)
    }

    public func snoopRecords() async -> [SnoopAuditRecord] {
        await interceptor.auditRecords()
    }

    @discardableResult
    public func triggerReplay(roomId: String?) async -> Bool {
        guard let replayed = await interceptor.consumeReplayFrame(roomId: roomId) else {
            return false
        }
        guard let data = try? replayed.encodedJSON() else { return false }
        let targets = await registry.targets(
            in: replayed.roomId,
            from: replayed.fromPeerId,
            to: replayed.toPeerId
        )
        for target in targets {
            target.send(data)
        }
        return !targets.isEmpty
    }

    // MARK: - Connection Handling

    private func acceptConnection(_ connection: NWConnection) {
        let connId = UUID()
        let loopback = Self.isLoopbackEndpoint(connection.endpoint)
        connections[connId] = connection

        let handle = ClientHandle(connectionId: connId, isLoopback: loopback) { data in
            Self.sendWebSocketText(data, on: connection)
        }

        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .failed, .cancelled:
                Task { await self.handleDisconnect(connectionId: connId) }
            default:
                break
            }
        }

        connection.start(queue: queue)
        scheduleReceive(connection: connection, handle: handle)
    }

    private nonisolated func scheduleReceive(connection: NWConnection, handle: ClientHandle) {
        connection.receiveMessage { [weak self] content, context, isComplete, error in
            guard let self else { return }
            if let error {
                _ = error
                connection.cancel()
                Task { await self.handleDisconnect(connectionId: handle.connectionId) }
                return
            }

            if let metadata = context?.protocolMetadata(definition: NWProtocolWebSocket.definition)
                as? NWProtocolWebSocket.Metadata,
               metadata.opcode == .close
            {
                connection.cancel()
                Task { await self.handleDisconnect(connectionId: handle.connectionId) }
                return
            }

            if isComplete && (content == nil || content?.isEmpty == true) {
                connection.cancel()
                Task { await self.handleDisconnect(connectionId: handle.connectionId) }
                return
            }

            if let data = content, !data.isEmpty {
                Task {
                    await self.handleIncomingData(data, from: handle)
                }
            }

            self.scheduleReceive(connection: connection, handle: handle)
        }
    }

    private func handleDisconnect(connectionId: UUID) async {
        guard connections.removeValue(forKey: connectionId) != nil else { return }
        let updates = await registry.disconnect(connectionId: connectionId)
        for update in updates where !update.recipients.isEmpty {
            let notice = RelayEnvelope(
                type: .peerList,
                roomId: update.roomId,
                fromPeerId: "relay",
                peers: update.peers
            )
            if let data = try? notice.encodedJSON() {
                for recipient in update.recipients {
                    recipient.send(data)
                }
            }
        }
    }

    private func handleIncomingData(_ data: Data, from handle: ClientHandle) async {
        guard data.count <= RelayEnvelope.maxFrameBytes else {
            sendError(.frameTooLarge, roomId: "", to: handle)
            return
        }

        let envelope: RelayEnvelope
        do {
            envelope = try RelayEnvelope.decodeJSON(data)
        } catch {
            sendError(.invalidEnvelope, roomId: "", to: handle)
            return
        }

        guard envelope.v == RelayEnvelope.currentVersion else {
            sendError(.unsupportedVersion, roomId: envelope.roomId, to: handle)
            return
        }

        switch envelope.type {
        case .join:
            do {
                let (peers, recipients) = try await registry.join(
                    roomId: envelope.roomId,
                    peerId: envelope.fromPeerId,
                    handle: handle
                )
                let peerList = RelayEnvelope(
                    type: .peerList,
                    roomId: envelope.roomId,
                    fromPeerId: "relay",
                    peers: peers
                )
                if let encoded = try? peerList.encodedJSON() {
                    for recipient in recipients {
                        recipient.send(encoded)
                    }
                }
            } catch RelayServerError.roomFull {
                sendError(.roomFull, roomId: envelope.roomId, to: handle)
            } catch {
                sendError(.invalidEnvelope, roomId: envelope.roomId, to: handle)
            }

        case .leave:
            if let update = await registry.leave(roomId: envelope.roomId, peerId: envelope.fromPeerId) {
                let peerList = RelayEnvelope(
                    type: .peerList,
                    roomId: envelope.roomId,
                    fromPeerId: "relay",
                    peers: update.peers
                )
                if let encoded = try? peerList.encodedJSON() {
                    for recipient in update.recipients {
                        recipient.send(encoded)
                    }
                }
            }

        case .relayFrame:
            guard let b64 = envelope.payloadBase64, Data(base64Encoded: b64) != nil else {
                sendError(.invalidEnvelope, roomId: envelope.roomId, to: handle)
                return
            }
            let (outbound, snoopRecord) = await interceptor.inspectAndTransform(envelope)
            if let snoopRecord {
                if config.snoopLogToStdout {
                    print(
                        "[RELAY-SNOOP] room=\(snoopRecord.roomId) from=\(snoopRecord.fromPeerId.prefix(8)) "
                        + "to=\(snoopRecord.toPeerId?.prefix(8) ?? "*") kind=\(snoopRecord.frameKind.rawValue) "
                        + "bytes=\(snoopRecord.payloadByteCount) preview=\(snoopRecord.payloadPreviewBase64)"
                    )
                }
                if config.enableSecurityLab {
                    let snoopEnvelope = RelayEnvelope(
                        type: .snoopEvent,
                        roomId: snoopRecord.roomId,
                        fromPeerId: "relay",
                        snoopRecord: snoopRecord
                    )
                    if let snoopData = try? snoopEnvelope.encodedJSON() {
                        let listeners = await registry.loopbackRecipients(in: snoopRecord.roomId)
                        for listener in listeners {
                            listener.send(snoopData)
                        }
                    }
                }
            }

            let targets = await registry.targets(
                in: outbound.roomId,
                from: outbound.fromPeerId,
                to: outbound.toPeerId
            )
            if targets.isEmpty, outbound.toPeerId != nil {
                sendError(.peerNotFound, roomId: outbound.roomId, to: handle)
                return
            }
            if let encoded = try? outbound.encodedJSON() {
                for target in targets {
                    target.send(encoded)
                }
            }

        case .adminConfig:
            guard config.enableSecurityLab, handle.isLoopback, let newConfig = envelope.adminConfig else {
                sendError(.adminUnauthorized, roomId: envelope.roomId, to: handle)
                return
            }
            await interceptor.updateConfig(newConfig)
            if newConfig.replayLastChatFrame {
                await triggerReplay(roomId: envelope.roomId.isEmpty ? nil : envelope.roomId)
            }

        case .peerList, .error, .snoopEvent:
            // Server-originated frame types are ignored from clients.
            break
        }
    }

    private func sendError(_ code: RelayErrorCode, roomId: String, to handle: ClientHandle) {
        let errEnv = RelayEnvelope(
            type: .error,
            roomId: roomId,
            fromPeerId: "relay",
            errorCode: code.rawValue
        )
        if let encoded = try? errEnv.encodedJSON() {
            handle.send(encoded)
        }
    }

    private static func sendWebSocketText(_ data: Data, on connection: NWConnection) {
        let metadata = NWProtocolWebSocket.Metadata(opcode: .text)
        let context = NWConnection.ContentContext(
            identifier: "relay-text",
            metadata: [metadata]
        )
        connection.send(
            content: data,
            contentContext: context,
            isComplete: true,
            completion: .idempotent
        )
    }

    private static func isLoopbackEndpoint(_ endpoint: NWEndpoint) -> Bool {
        switch endpoint {
        case .hostPort(let host, _):
            switch host {
            case .ipv4(let v4):
                let bytes = v4.rawValue
                return bytes.count == 4 && bytes[0] == 127
            case .ipv6(let v6):
                let bytes = Array(v6.rawValue)
                // ::1 or ::ffff:127.x.x.x
                let isIPv6Loopback = bytes.count == 16 && bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] == 1
                let isMappedV4Loopback = bytes.count == 16
                    && bytes.prefix(10).allSatisfy { $0 == 0 }
                    && bytes[10] == 0xFF && bytes[11] == 0xFF && bytes[12] == 127
                return isIPv6Loopback || isMappedV4Loopback
            case .name(let hostname, _):
                return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
            @unknown default:
                return false
            }
        default:
            return false
        }
    }
}

private final class ResumeOnceGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false

    func resume(_ action: () -> Void) {
        lock.lock()
        guard !resumed else {
            lock.unlock()
            return
        }
        resumed = true
        lock.unlock()
        action()
    }
}
