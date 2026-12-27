import CommonCrypto
import Foundation
import Network
import RelayWireContract

/// Length-prefixed binary framer (`UInt32(bigEndian length) || payload`) that handles
/// partial reads, coalesced packets, and rejects frames exceeding `maxFrameBytes`.
public struct LengthPrefixedFramer: Sendable {
    public let maxFrameBytes: Int
    private var buffer = Data()

    public init(maxFrameBytes: Int = RelayEnvelope.maxFrameBytes) {
        self.maxFrameBytes = maxFrameBytes
    }

    public static func encode(_ payload: Data, maxFrameBytes: Int = RelayEnvelope.maxFrameBytes) throws -> Data {
        guard payload.count <= maxFrameBytes else {
            throw TransportError.frameTooLarge(actual: payload.count, maxAllowed: maxFrameBytes)
        }
        var out = Data()
        out.reserveCapacity(4 + payload.count)
        var bigLen = UInt32(payload.count).bigEndian
        Swift.withUnsafeBytes(of: &bigLen) { out.append(contentsOf: $0) }
        out.append(payload)
        return out
    }

    public mutating func appendAndExtract(_ chunk: Data) throws -> [Data] {
        buffer.append(chunk)
        var extracted: [Data] = []

        while buffer.count >= 4 {
            let b0 = UInt32(buffer[buffer.startIndex])
            let b1 = UInt32(buffer[buffer.index(buffer.startIndex, offsetBy: 1)])
            let b2 = UInt32(buffer[buffer.index(buffer.startIndex, offsetBy: 2)])
            let b3 = UInt32(buffer[buffer.index(buffer.startIndex, offsetBy: 3)])
            let length = Int((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)

            guard length <= maxFrameBytes else {
                buffer.removeAll(keepingCapacity: false)
                throw TransportError.frameTooLarge(actual: length, maxAllowed: maxFrameBytes)
            }
            guard buffer.count >= 4 + length else {
                break
            }

            let bodyStart = buffer.index(buffer.startIndex, offsetBy: 4)
            let bodyEnd = buffer.index(bodyStart, offsetBy: length)
            extracted.append(Data(buffer[bodyStart..<bodyEnd]))
            buffer.removeFirst(4 + length)
        }

        return extracted
    }
}

public actor LanDirectTransport: TransportAdapter {
    public static let bonjourServiceType = "_p2pchat._tcp"

    public nonisolated let events: AsyncStream<TransportEvent>
    private let continuation: AsyncStream<TransportEvent>.Continuation

    private let enableBonjour: Bool
    private let queue = DispatchQueue(label: "chatroom.transport.lan", qos: .userInitiated)

    private var roomId: String?
    private var roomHash: String?
    private var localPeerId: String?
    private var listener: NWListener?
    private var browser: NWBrowser?
    private var peerConnections: [String: NWConnection] = [:]
    private var anonymousConnections: [UUID: NWConnection] = [:]
    private var framers: [UUID: LengthPrefixedFramer] = [:]
    public private(set) var listeningPort: UInt16?
    private var isStopped: Bool = true

    public init(enableBonjour: Bool = true) {
        self.enableBonjour = enableBonjour
        var captured: AsyncStream<TransportEvent>.Continuation!
        self.events = AsyncStream { continuation in
            captured = continuation
        }
        self.continuation = captured
    }

    public static func computeRoomHash(_ roomId: String) -> String {
        let data = Data("ChatRoom-v1-lan:\(roomId)".utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { raw in
            _ = CC_SHA256(raw.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    public func start(roomId: String, localPeerId: String) async throws {
        self.roomId = roomId
        let hash = Self.computeRoomHash(roomId)
        self.roomHash = hash
        self.localPeerId = localPeerId
        self.isStopped = false

        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true

        let nwListener: NWListener
        do {
            nwListener = try NWListener(using: parameters)
        } catch {
            throw TransportError.connectionFailed(error.localizedDescription)
        }

        if enableBonjour {
            let txt = NWTXTRecord([
                "v": "1",
                "roomHash": hash,
                "peerId": localPeerId
            ])
            nwListener.service = NWListener.Service(
                name: "chat-\(localPeerId.prefix(12))",
                type: Self.bonjourServiceType,
                txtRecord: txt
            )
        }

        self.listener = nwListener

        let port: UInt16 = try await withCheckedThrowingContinuation { cont in
            let gate = OnceGate()
            nwListener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let p = nwListener.port?.rawValue {
                        gate.run { cont.resume(returning: p) }
                    } else {
                        gate.run { cont.resume(throwing: TransportError.connectionFailed("Missing LAN port")) }
                    }
                case .failed(let error):
                    gate.run { cont.resume(throwing: TransportError.connectionFailed(error.localizedDescription)) }
                case .cancelled:
                    gate.run { cont.resume(throwing: TransportError.connectionFailed("LAN listener cancelled")) }
                default:
                    break
                }
            }
            nwListener.newConnectionHandler = { [weak self] conn in
                guard let self else {
                    conn.cancel()
                    return
                }
                Task { await self.acceptIncoming(conn) }
            }
            nwListener.start(queue: self.queue)
        }

        self.listeningPort = port
        continuation.yield(.connected(.lanDirect))

        if enableBonjour {
            startBonjourBrowsing()
        }
    }

    /// Explicit direct TCP peer connection (used by deterministic loopback tests and manual LAN peers).
    public func connectDirect(host: String, port: UInt16, remotePeerId: String) async throws {
        guard !isStopped, let roomId, let localPeerId else {
            throw TransportError.notStarted
        }
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw TransportError.connectionFailed("Invalid port \(port)")
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        try await openOutbound(to: endpoint, remotePeerId: remotePeerId, roomId: roomId, localPeerId: localPeerId)
    }

    public func stop() async {
        isStopped = true
        browser?.cancel()
        browser = nil
        listener?.cancel()
        listener = nil
        listeningPort = nil

        for (_, conn) in peerConnections {
            conn.cancel()
        }
        peerConnections.removeAll()
        for (_, conn) in anonymousConnections {
            conn.cancel()
        }
        anonymousConnections.removeAll()
        framers.removeAll()
        continuation.yield(.disconnected(.lanDirect, reason: "stopped"))
    }

    public func send(_ frame: TransportFrame) async throws {
        guard !isStopped else { throw TransportError.notStarted }
        let envelope = RelayEnvelope(
            type: .relayFrame,
            roomId: frame.roomId,
            fromPeerId: frame.fromPeerId,
            toPeerId: frame.toPeerId,
            frameKind: frame.kind,
            payloadBase64: frame.payload.base64EncodedString(),
            tsMs: frame.timestampMs
        )
        let json = try envelope.encodedJSON()
        let framed = try LengthPrefixedFramer.encode(json)

        if let target = frame.toPeerId {
            guard let conn = peerConnections[target] else {
                throw TransportError.noAvailableRoute
            }
            try await sendRaw(framed, on: conn)
        } else {
            for (_, conn) in peerConnections {
                try? await sendRaw(framed, on: conn)
            }
        }
    }

    // MARK: - Bonjour Discovery

    private func startBonjourBrowsing() {
        let params = NWParameters()
        params.includePeerToPeer = true
        let nwBrowser = NWBrowser(
            for: .bonjourWithTXTRecord(type: Self.bonjourServiceType, domain: nil),
            using: params
        )
        self.browser = nwBrowser
        nwBrowser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            Task { await self.handleBrowseResults(results) }
        }
        nwBrowser.start(queue: queue)
    }

    private func handleBrowseResults(_ results: Set<NWBrowser.Result>) async {
        guard !isStopped, let roomId, let roomHash, let localPeerId else { return }
        for result in results {
            guard case .bonjour(let txt) = result.metadata else { continue }
            guard
                txt["v"] == "1",
                txt["roomHash"] == roomHash,
                let remotePeerId = txt["peerId"],
                remotePeerId != localPeerId,
                peerConnections[remotePeerId] == nil
            else {
                continue
            }
            // Deterministic initiator avoids duplicate TCP sockets between two LAN peers.
            if localPeerId < remotePeerId {
                try? await openOutbound(
                    to: result.endpoint,
                    remotePeerId: remotePeerId,
                    roomId: roomId,
                    localPeerId: localPeerId
                )
            }
        }
    }

    // MARK: - Connection Management

    private func openOutbound(
        to endpoint: NWEndpoint,
        remotePeerId: String,
        roomId: String,
        localPeerId: String
    ) async throws {
        let connId = UUID()
        let conn = NWConnection(to: endpoint, using: .tcp)
        framers[connId] = LengthPrefixedFramer()
        peerConnections[remotePeerId] = conn

        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let gate = OnceGate()
            conn.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    gate.run { cont.resume() }
                case .failed(let error):
                    gate.run { cont.resume(throwing: TransportError.connectionFailed(error.localizedDescription)) }
                    Task { await self?.removePeerConnection(peerId: remotePeerId, connId: connId) }
                case .cancelled:
                    gate.run { cont.resume(throwing: TransportError.connectionFailed("Connection cancelled")) }
                    Task { await self?.removePeerConnection(peerId: remotePeerId, connId: connId) }
                default:
                    break
                }
            }
            conn.start(queue: self.queue)
        }

        // Announce our peerId via a lightweight join envelope over the direct socket.
        let hello = RelayEnvelope(type: .join, roomId: roomId, fromPeerId: localPeerId)
        let framedHello = try LengthPrefixedFramer.encode(try hello.encodedJSON())
        try await sendRaw(framedHello, on: conn)

        emitDirectPeers(newPeer: remotePeerId)
        scheduleRead(conn: conn, connId: connId, boundPeerId: remotePeerId)
    }

    private func acceptIncoming(_ conn: NWConnection) {
        let connId = UUID()
        anonymousConnections[connId] = conn
        framers[connId] = LengthPrefixedFramer()

        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled:
                Task { await self?.cleanupConnection(connId: connId) }
            default:
                break
            }
        }
        conn.start(queue: queue)
        scheduleRead(conn: conn, connId: connId, boundPeerId: nil)
    }

    private nonisolated func scheduleRead(conn: NWConnection, connId: UUID, boundPeerId: String?) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] content, _, isComplete, error in
            guard let self else { return }
            if error != nil || (isComplete && (content == nil || content?.isEmpty == true)) {
                conn.cancel()
                Task { await self.cleanupConnection(connId: connId) }
                return
            }

            if let chunk = content, !chunk.isEmpty {
                Task {
                    await self.processChunk(chunk, conn: conn, connId: connId)
                }
            }

            self.scheduleRead(conn: conn, connId: connId, boundPeerId: boundPeerId)
        }
    }

    private func processChunk(_ chunk: Data, conn: NWConnection, connId: UUID) {
        var framer = framers[connId] ?? LengthPrefixedFramer()
        let frames: [Data]
        do {
            frames = try framer.appendAndExtract(chunk)
        } catch {
            // Oversized / malformed frame -> immediately drop connection.
            conn.cancel()
            cleanupConnection(connId: connId)
            return
        }
        framers[connId] = framer

        for raw in frames {
            guard let envelope = try? RelayEnvelope.decodeJSON(raw),
                  envelope.v == RelayEnvelope.currentVersion,
                  envelope.roomId == roomId
            else {
                continue
            }

            switch envelope.type {
            case .join:
                let peerId = envelope.fromPeerId
                anonymousConnections.removeValue(forKey: connId)
                peerConnections[peerId] = conn
                emitDirectPeers(newPeer: peerId)
            case .relayFrame:
                guard
                    let kind = envelope.frameKind,
                    let b64 = envelope.payloadBase64,
                    let payload = Data(base64Encoded: b64)
                else {
                    continue
                }
                if peerConnections[envelope.fromPeerId] == nil {
                    anonymousConnections.removeValue(forKey: connId)
                    peerConnections[envelope.fromPeerId] = conn
                    emitDirectPeers(newPeer: envelope.fromPeerId)
                }
                continuation.yield(.frameReceived(TransportFrame(
                    roomId: envelope.roomId,
                    fromPeerId: envelope.fromPeerId,
                    toPeerId: envelope.toPeerId,
                    kind: kind,
                    payload: payload,
                    timestampMs: envelope.tsMs
                )))
            default:
                break
            }
        }
    }

    private func emitDirectPeers(newPeer: String) {
        var peers = Set(peerConnections.keys)
        if let localPeerId {
            peers.insert(localPeerId)
        }
        continuation.yield(.routeChanged(peerId: newPeer, route: .lanDirect))
        continuation.yield(.peersUpdated(Array(peers).sorted()))
    }

    private func removePeerConnection(peerId: String, connId: UUID) {
        peerConnections.removeValue(forKey: peerId)
        framers.removeValue(forKey: connId)
        var peers = Set(peerConnections.keys)
        if let localPeerId { peers.insert(localPeerId) }
        continuation.yield(.peersUpdated(Array(peers).sorted()))
    }

    private func cleanupConnection(connId: UUID) {
        anonymousConnections.removeValue(forKey: connId)
        framers.removeValue(forKey: connId)
        let matchingPeers = peerConnections.compactMap { peer, conn -> String? in
            switch conn.state {
            case .cancelled, .failed:
                return peer
            default:
                return nil
            }
        }
        for peer in matchingPeers {
            peerConnections.removeValue(forKey: peer)
        }
        if !matchingPeers.isEmpty {
            var peers = Set(peerConnections.keys)
            if let localPeerId { peers.insert(localPeerId) }
            continuation.yield(.peersUpdated(Array(peers).sorted()))
        }
    }

    private func sendRaw(_ data: Data, on conn: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if let error {
                    cont.resume(throwing: TransportError.sendFailed(error.localizedDescription))
                } else {
                    cont.resume()
                }
            })
        }
    }
}

private final class OnceGate: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    func run(_ block: () -> Void) {
        lock.lock()
        guard !done else {
            lock.unlock()
            return
        }
        done = true
        lock.unlock()
        block()
    }
}
