import ChatCryptoCore
import ChatRoomEngine
import ChatTransport
import Foundation
import RelayServerLib
import RelayWireContract
import Testing

/// Wraps any TransportAdapter to capture every single outbound raw frame for V1 wire audits.
actor WireCapturingTransport: TransportAdapter {
    nonisolated let events: AsyncStream<TransportEvent>
    private let inner: any TransportAdapter
    private(set) var capturedOutboundFrames: [TransportFrame] = []

    init(wrapping inner: any TransportAdapter) {
        self.inner = inner
        self.events = inner.events
    }

    func start(roomId: String, localPeerId: String) async throws {
        try await inner.start(roomId: roomId, localPeerId: localPeerId)
    }

    func stop() async {
        await inner.stop()
    }

    func send(_ frame: TransportFrame) async throws {
        capturedOutboundFrames.append(frame)
        try await inner.send(frame)
    }

    func sendAdminConfig(_ config: AdversarialConfig) async throws {
        try await inner.sendAdminConfig(config)
    }
}

@Suite("End-to-End Verifiable Security Boundary Suite (V1–V5)")
struct SecurityBoundaryVerificationTests {
    @Test func v1AndV2WireContainsNoPlaintextAlignsFixedPaddingBucketsAndRelaySnoopSeesOnlyOpaqueMetadata() async throws {
        let server = RelayServer(config: RelayServerConfig(
            port: 0,
            enableSecurityLab: true
        ))
        let port = try await server.start()
        await server.setAdversarialConfig(AdversarialConfig(snoopEnabled: true))
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let aliceTap = WireCapturingTransport(wrapping: RelayWebSocketTransport(relayURL: url))
        let alice = try ChatRoomEngine(
            config: ChatRoomConfig(profile: "v1-alice", relayURL: url, enableLanDirect: false),
            transportFactory: { _ in aliceTap }
        )
        let bob = try makeRelayOnlyEngine(profile: "v1-bob", relayURL: url)

        let bobId = await bob.localIdentitySummary().peerId
        let evA = EngineEventCollector()
        let evB = EngineEventCollector()
        let tA = Task { for await ev in alice.events { await evA.record(ev) } }
        let tB = Task { for await ev in bob.events { await evB.record(ev) } }
        defer {
            tA.cancel(); tB.cancel()
            Task { await alice.destroySession(); await bob.destroySession() }
        }

        try await alice.joinRoom(roomId: "v1v2-room", displayName: "Alice-Secret-Nick")
        try await bob.joinRoom(roomId: "v1v2-room", displayName: "Bob-Secret-Nick")

        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }

        let shortSecret = "SECRET_TOKEN_9981"
        let mediumSecret = "中文敏感口令_7744_" + String(repeating: "X", count: 320)

        _ = try await alice.sendMessage(shortSecret)
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == shortSecret }
            return false
        }

        _ = try await alice.sendMessage(mediumSecret)
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == mediumSecret }
            return false
        }

        // V1 assertions on raw outbound wire bytes:
        let outbound = await aliceTap.capturedOutboundFrames
        let chatFrames = outbound.filter { $0.kind == .chat }
        #expect(chatFrames.count >= 2)

        for frame in outbound {
            let textView = String(decoding: frame.payload, as: UTF8.self)
            #expect(!textView.contains(shortSecret))
            #expect(!textView.contains("中文敏感口令_7744_"))
            #expect(!textView.contains("Alice-Secret-Nick"))
        }

        // Every encrypted chat frame's ciphertext length MUST align to [256, 1024, 4096].
        var observedBuckets: [Int] = []
        for chatFrame in chatFrames {
            let decoded = try EncryptedMessageFrame.decode(from: chatFrame.payload)
            #expect(FixedLengthPadding.buckets.contains(decoded.ciphertext.count))
            observedBuckets.append(decoded.ciphertext.count)
        }
        #expect(observedBuckets.contains(256))
        #expect(observedBuckets.contains(1024))

        // V2 assertions on RelayServer snoop audit log:
        let snoopRecords = await server.snoopRecords()
        #expect(!snoopRecords.isEmpty)
        for rec in snoopRecords {
            #expect(!rec.utf8DecodeAttempt.contains(shortSecret))
            #expect(!rec.utf8DecodeAttempt.contains("中文敏感口令_7744_"))
            #expect(!rec.payloadPreviewBase64.contains(shortSecret))
            #expect(rec.roomId == "v1v2-room")
            #expect(rec.payloadByteCount > 0)
        }
    }

    @Test func v3UnverifiedMitmSucceedsButDivergesSafetyNumbersProvingWhyVerificationMatters() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let mitm = try AdversarialMitmRewriter()
        await server.setMitmRewriter(mitm.makeRewriterClosure())
        await server.setAdversarialConfig(AdversarialConfig(mitmKeySubstitutionEnabled: true))

        // Fresh unverified peers (empty TrustStore) -> honest proof that without verification, MITM establishes dual sessions!
        let alice = try makeRelayOnlyEngine(profile: "v3-alice", relayURL: url)
        let bob = try makeRelayOnlyEngine(profile: "v3-bob", relayURL: url)
        let aliceId = await alice.localIdentitySummary().peerId
        let bobId = await bob.localIdentitySummary().peerId

        let evA = EngineEventCollector()
        let evB = EngineEventCollector()
        let tA = Task { for await ev in alice.events { await evA.record(ev) } }
        let tB = Task { for await ev in bob.events { await evB.record(ev) } }
        defer {
            tA.cancel(); tB.cancel()
            Task { await alice.destroySession(); await bob.destroySession() }
        }

        try await alice.joinRoom(roomId: "v3-mitm-room", displayName: "Alice")
        try await bob.joinRoom(roomId: "v3-mitm-room", displayName: "Bob")

        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await evB.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }

        #expect(mitm.completedDualMitmHandshakes == 1)

        // Out-of-band Safety Numbers MUST diverge, immediately exposing the MITM!
        let safetyA = try #require(await alice.snapshot().peers.first(where: { $0.peerId == bobId })?.safetyNumber)
        let safetyB = try #require(await bob.snapshot().peers.first(where: { $0.peerId == aliceId })?.safetyNumber)
        #expect(safetyA != safetyB)
    }

    @Test func v4SingleBitTamperAndHistoricalReplayAreDetectedAndDroppedWithoutDeliveringDirtyMessages() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let alice = try makeRelayOnlyEngine(profile: "v4-alice", relayURL: url)
        let bob = try makeRelayOnlyEngine(profile: "v4-bob", relayURL: url)
        let aliceId = await alice.localIdentitySummary().peerId
        let bobId = await bob.localIdentitySummary().peerId

        let evA = EngineEventCollector()
        let evB = EngineEventCollector()
        let tA = Task { for await ev in alice.events { await evA.record(ev) } }
        let tB = Task { for await ev in bob.events { await evB.record(ev) } }
        defer {
            tA.cancel(); tB.cancel()
            Task { await alice.destroySession(); await bob.destroySession() }
        }

        try await alice.joinRoom(roomId: "v4-room", displayName: "Alice")
        try await bob.joinRoom(roomId: "v4-room", displayName: "Bob")

        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await evB.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }

        // Send 1 clean message first so RelayServer captures a valid chat frame for replay later.
        _ = try await alice.sendMessage("Valid message #1")
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == "Valid message #1" }
            return false
        }

        // V4-A: Trigger 1-bit tamper on next chat frame!
        await server.setAdversarialConfig(AdversarialConfig(tamperNextChatFrame: true))
        _ = try await alice.sendMessage("Tampered message #2")

        let tamperAlert = try await evB.waitFor {
            if case .securityAlert(.tamperedOrInvalidMessage(let from)) = $0 { return from == aliceId }
            return false
        }
        #expect(tamperAlert == .securityAlert(.tamperedOrInvalidMessage(peerId: aliceId)))

        // V4-B: Trigger replay of Valid message #1!
        try await alice.sendRelayAdminConfig(AdversarialConfig(replayLastChatFrame: true))
        let replayAlert = try await evB.waitFor {
            if case .securityAlert(.replayedMessageDropped(let from, _)) = $0 { return from == aliceId }
            return false
        }
        guard case .securityAlert(.replayedMessageDropped(let from, _)) = replayAlert else {
            Issue.record("Expected replayedMessageDropped")
            return
        }
        #expect(from == aliceId)

        // Subsequent legitimate message #3 still decrypts cleanly (tamper did NOT desync ratchet!).
        _ = try await alice.sendMessage("Healthy message #3 after attack")
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == "Healthy message #3 after attack" }
            return false
        }

        // Verify Bob's message store contains ONLY the 2 valid messages and ZERO tampered/replayed duplicates.
        let bobMessages = await bob.snapshot().messages.map(\.text)
        #expect(bobMessages == ["Valid message #1", "Healthy message #3 after attack"])
    }

    @Test func v5ForwardSecrecySelfCheckReportsZeroHistoricalDecryptions() throws {
        let report = try SymmetricRatchetSession.runForwardSecrecySelfCheck()
        #expect(report.passed)
        #expect(report.totalHistoricalMessages == 4)
        #expect(report.decryptedWithLaterKeyCount == 0)
    }
}
