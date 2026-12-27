import Foundation
import RelayWireContract

public actor RelayWebSocketTransport: TransportAdapter {
    public nonisolated let events: AsyncStream<TransportEvent>
    private let continuation: AsyncStream<TransportEvent>.Continuation

    public let relayURL: URL
    private let maxReconnectDelaySeconds: Double

    private var roomId: String?
    private var localPeerId: String?
    private var session: URLSession?
    private var webSocketTask: URLSessionWebSocketTask?
    private var isStopped: Bool = true
    private var reconnectTask: Task<Void, Never>?
    private var reconnectAttempt: Int = 0

    public init(relayURL: URL, maxReconnectDelaySeconds: Double = 5.0) {
        self.relayURL = relayURL
        self.maxReconnectDelaySeconds = maxReconnectDelaySeconds
        var captured: AsyncStream<TransportEvent>.Continuation!
        self.events = AsyncStream { continuation in
            captured = continuation
        }
        self.continuation = captured
    }

    public func start(roomId: String, localPeerId: String) async throws {
        self.roomId = roomId
        self.localPeerId = localPeerId
        self.isStopped = false
        self.reconnectAttempt = 0
        try await openAndJoin()
    }

    public func stop() async {
        isStopped = true
        reconnectTask?.cancel()
        reconnectTask = nil

        if let roomId, let localPeerId, let ws = webSocketTask {
            let leave = RelayEnvelope(type: .leave, roomId: roomId, fromPeerId: localPeerId)
            if let data = try? leave.encodedJSON() {
                let text = String(decoding: data, as: UTF8.self)
                try? await ws.send(.string(text))
            }
        }

        webSocketTask?.cancel(with: .normalClosure, reason: nil)
        webSocketTask = nil
        session?.invalidateAndCancel()
        session = nil
        continuation.yield(.disconnected(.relayFallback, reason: "stopped"))
    }

    public func send(_ frame: TransportFrame) async throws {
        guard !isStopped, let ws = webSocketTask else {
            throw TransportError.notStarted
        }
        let envelope = RelayEnvelope(
            type: .relayFrame,
            roomId: frame.roomId,
            fromPeerId: frame.fromPeerId,
            toPeerId: frame.toPeerId,
            frameKind: frame.kind,
            payloadBase64: frame.payload.base64EncodedString(),
            tsMs: frame.timestampMs
        )
        let data = try envelope.encodedJSON()
        guard data.count <= RelayEnvelope.maxFrameBytes else {
            throw TransportError.frameTooLarge(actual: data.count, maxAllowed: RelayEnvelope.maxFrameBytes)
        }
        let text = String(decoding: data, as: UTF8.self)
        do {
            try await ws.send(.string(text))
        } catch {
            throw TransportError.sendFailed(error.localizedDescription)
        }
    }

    public func sendAdminConfig(_ config: AdversarialConfig) async throws {
        guard !isStopped, let ws = webSocketTask, let roomId, let localPeerId else {
            throw TransportError.notStarted
        }
        let envelope = RelayEnvelope(
            type: .adminConfig,
            roomId: roomId,
            fromPeerId: localPeerId,
            adminConfig: config
        )
        let data = try envelope.encodedJSON()
        let text = String(decoding: data, as: UTF8.self)
        do {
            try await ws.send(.string(text))
        } catch {
            throw TransportError.sendFailed(error.localizedDescription)
        }
    }

    // MARK: - Connection & Reconnect Lifecycle

    private func openAndJoin() async throws {
        guard !isStopped, let roomId, let localPeerId else { return }

        webSocketTask?.cancel(with: .goingAway, reason: nil)
        session?.invalidateAndCancel()

        let urlSession = URLSession(configuration: .ephemeral)
        let task = urlSession.webSocketTask(with: relayURL)
        self.session = urlSession
        self.webSocketTask = task
        task.resume()

        let join = RelayEnvelope(type: .join, roomId: roomId, fromPeerId: localPeerId)
        let encoded = try join.encodedJSON()
        let text = String(decoding: encoded, as: UTF8.self)
        do {
            try await task.send(.string(text))
        } catch {
            throw TransportError.connectionFailed(error.localizedDescription)
        }

        reconnectAttempt = 0
        continuation.yield(.connected(.relayFallback))
        startReceiveLoop(for: task)
    }

    private nonisolated func startReceiveLoop(for task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let message):
                Task {
                    await self.handleWebSocketMessage(message)
                }
                self.startReceiveLoop(for: task)
            case .failure(let error):
                Task {
                    await self.handleSocketFailure(error, failedTask: task)
                }
            }
        }
    }

    private func handleWebSocketMessage(_ message: URLSessionWebSocketTask.Message) {
        let rawData: Data
        switch message {
        case .string(let text):
            rawData = Data(text.utf8)
        case .data(let data):
            rawData = data
        @unknown default:
            return
        }

        guard rawData.count <= RelayEnvelope.maxFrameBytes else { return }
        guard let envelope = try? RelayEnvelope.decodeJSON(rawData) else { return }
        guard envelope.v == RelayEnvelope.currentVersion else { return }

        switch envelope.type {
        case .peerList:
            if let peers = envelope.peers {
                continuation.yield(.peersUpdated(peers))
            }
        case .relayFrame:
            guard
                let kind = envelope.frameKind,
                let b64 = envelope.payloadBase64,
                let payload = Data(base64Encoded: b64)
            else {
                return
            }
            let frame = TransportFrame(
                roomId: envelope.roomId,
                fromPeerId: envelope.fromPeerId,
                toPeerId: envelope.toPeerId,
                kind: kind,
                payload: payload,
                timestampMs: envelope.tsMs
            )
            continuation.yield(.frameReceived(frame))
        case .snoopEvent:
            if let record = envelope.snoopRecord {
                continuation.yield(.snoopObserved(record))
            }
        case .error:
            if let code = envelope.errorCode {
                continuation.yield(.serverError(code))
            }
        case .join, .leave, .adminConfig:
            break
        }
    }

    private func handleSocketFailure(_ error: Error, failedTask: URLSessionWebSocketTask) {
        guard !isStopped, failedTask === webSocketTask else { return }
        webSocketTask = nil
        continuation.yield(.disconnected(.relayFallback, reason: error.localizedDescription))
        scheduleReconnect()
    }

    private func scheduleReconnect() {
        guard !isStopped else { return }
        reconnectTask?.cancel()
        reconnectAttempt += 1
        let backoff = min(maxReconnectDelaySeconds, 0.2 * pow(2.0, Double(reconnectAttempt - 1)))

        reconnectTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(backoff))
            guard !Task.isCancelled, let self else { return }
            await self.attemptReconnect()
        }
    }

    private func attemptReconnect() async {
        guard !isStopped else { return }
        do {
            try await openAndJoin()
        } catch {
            scheduleReconnect()
        }
    }
}
