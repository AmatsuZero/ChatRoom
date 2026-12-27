import Foundation
import RelayServerLib
import RelayWireContract
import Testing

final class TestWSClient: @unchecked Sendable {
    let task: URLSessionWebSocketTask
    private let session: URLSession
    private let inbox = EnvelopeInbox()

    init(port: UInt16) {
        let config = URLSessionConfiguration.ephemeral
        self.session = URLSession(configuration: config)
        let url = URL(string: "ws://127.0.0.1:\(port)")!
        self.task = session.webSocketTask(with: url)
        self.task.resume()
        startReceiveLoop()
    }

    private func startReceiveLoop() {
        task.receive { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let message):
                let env: RelayEnvelope?
                switch message {
                case .string(let text):
                    env = try? RelayEnvelope.decodeJSON(Data(text.utf8))
                case .data(let data):
                    env = try? RelayEnvelope.decodeJSON(data)
                @unknown default:
                    env = nil
                }
                if let env {
                    Task { await self.inbox.push(env) }
                }
                self.startReceiveLoop()
            case .failure:
                Task { await self.inbox.finish() }
            }
        }
    }

    func send(_ envelope: RelayEnvelope) async throws {
        let data = try envelope.encodedJSON()
        let text = String(decoding: data, as: UTF8.self)
        try await task.send(.string(text))
    }

    func sendRawText(_ text: String) async throws {
        try await task.send(.string(text))
    }

    func receiveEnvelope(timeoutSeconds: Double = 3.0) async throws -> RelayEnvelope {
        try await inbox.pop(timeoutSeconds: timeoutSeconds)
    }

    func receiveUntil(
        timeoutSeconds: Double = 3.0,
        predicate: @escaping @Sendable (RelayEnvelope) -> Bool
    ) async throws -> RelayEnvelope {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            let remaining = max(0.1, deadline.timeIntervalSinceNow)
            let env = try await receiveEnvelope(timeoutSeconds: remaining)
            if predicate(env) {
                return env
            }
        }
        throw TestTimeoutError()
    }

    func close() {
        task.cancel(with: .normalClosure, reason: nil)
        session.invalidateAndCancel()
        Task { await inbox.finish() }
    }
}

actor EnvelopeInbox {
    private var buffer: [RelayEnvelope] = []
    private var waiters: [(id: UUID, continuation: CheckedContinuation<RelayEnvelope, Error>)] = []
    private var closed = false

    func push(_ env: RelayEnvelope) {
        if !waiters.isEmpty {
            let waiter = waiters.removeFirst()
            waiter.continuation.resume(returning: env)
        } else {
            buffer.append(env)
        }
    }

    func finish() {
        closed = true
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.continuation.resume(throwing: CancellationError())
        }
    }

    func pop(timeoutSeconds: Double) async throws -> RelayEnvelope {
        if !buffer.isEmpty {
            return buffer.removeFirst()
        }
        if closed {
            throw CancellationError()
        }
        let waiterId = UUID()
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(timeoutSeconds))
            await self?.timeoutWaiter(id: waiterId)
        }
        defer { timeoutTask.cancel() }
        return try await withCheckedThrowingContinuation { continuation in
            waiters.append((waiterId, continuation))
        }
    }

    private func timeoutWaiter(id: UUID) {
        if let idx = waiters.firstIndex(where: { $0.id == id }) {
            let waiter = waiters.remove(at: idx)
            waiter.continuation.resume(throwing: TestTimeoutError())
        }
    }
}

struct TestTimeoutError: Error {}

@Suite("RelayServer Room Routing & Capacity")
struct RelayRoomRoutingTests {
    @Test func enforces8PeerRoomLimitAndRejects9thWithRoomFull() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server.start()
        defer { Task { await server.stop() } }

        var clients: [TestWSClient] = []
        defer { clients.forEach { $0.close() } }

        for idx in 1...8 {
            let client = TestWSClient(port: port)
            clients.append(client)
            try await client.send(RelayEnvelope(type: .join, roomId: "room-cap", fromPeerId: "peer-\(idx)"))
            let list = try await client.receiveUntil { $0.type == .peerList && ($0.peers?.count == idx) }
            #expect(list.peers?.count == idx)
        }

        // 9th peer must be rejected with room_full.
        let ninth = TestWSClient(port: port)
        defer { ninth.close() }
        try await ninth.send(RelayEnvelope(type: .join, roomId: "room-cap", fromPeerId: "peer-9"))
        let errEnv = try await ninth.receiveUntil { $0.type == .error }
        #expect(errEnv.errorCode == RelayErrorCode.roomFull.rawValue)
    }

    @Test func unicastRelayFrameDeliversOnlyToTargetAndDisconnectCleansUp() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server.start()
        defer { Task { await server.stop() } }

        let alice = TestWSClient(port: port)
        let bob = TestWSClient(port: port)
        let charlie = TestWSClient(port: port)
        defer {
            alice.close()
            bob.close()
            charlie.close()
        }

        try await alice.send(RelayEnvelope(type: .join, roomId: "room-uni", fromPeerId: "alice"))
        try await bob.send(RelayEnvelope(type: .join, roomId: "room-uni", fromPeerId: "bob"))
        try await charlie.send(RelayEnvelope(type: .join, roomId: "room-uni", fromPeerId: "charlie"))

        _ = try await alice.receiveUntil { $0.type == .peerList && ($0.peers?.count == 3) }
        _ = try await bob.receiveUntil { $0.type == .peerList && ($0.peers?.count == 3) }
        _ = try await charlie.receiveUntil { $0.type == .peerList && ($0.peers?.count == 3) }

        let payload = Data([0xDE, 0xAD, 0xBE, 0xEF]).base64EncodedString()
        try await alice.send(
            RelayEnvelope(
                type: .relayFrame,
                roomId: "room-uni",
                fromPeerId: "alice",
                toPeerId: "bob",
                frameKind: .chat,
                payloadBase64: payload
            )
        )

        let bobFrame = try await bob.receiveUntil { $0.type == .relayFrame }
        #expect(bobFrame.fromPeerId == "alice")
        #expect(bobFrame.toPeerId == "bob")
        #expect(bobFrame.payloadBase64 == payload)

        // Charlie must NOT receive Alice->Bob unicast frame.
        do {
            _ = try await charlie.receiveEnvelope(timeoutSeconds: 0.25)
            Issue.record("Charlie unexpectedly received a unicast frame meant for Bob")
        } catch is TestTimeoutError {
            // Expected: silence on Charlie's socket.
        }

        // Disconnect Charlie -> Alice & Bob receive updated 2-peer list within 1 second.
        charlie.close()
        let aliceAfter = try await alice.receiveUntil(timeoutSeconds: 1.5) {
            $0.type == .peerList && $0.peers == ["alice", "bob"]
        }
        #expect(aliceAfter.peers == ["alice", "bob"])
    }

    @Test func rejectsMalformedJSONAndUnsupportedVersion() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server.start()
        defer { Task { await server.stop() } }

        let client = TestWSClient(port: port)
        defer { client.close() }

        try await client.sendRawText("{not valid json")
        let err1 = try await client.receiveUntil { $0.type == .error }
        #expect(err1.errorCode == RelayErrorCode.invalidEnvelope.rawValue)

        try await client.send(RelayEnvelope(v: 99, type: .join, roomId: "r", fromPeerId: "p"))
        let err2 = try await client.receiveUntil { $0.type == .error }
        #expect(err2.errorCode == RelayErrorCode.unsupportedVersion.rawValue)
    }
}
