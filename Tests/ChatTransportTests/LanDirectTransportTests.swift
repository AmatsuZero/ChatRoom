import ChatTransport
import Foundation
import RelayWireContract
import Testing

@Suite("LanDirectTransport Framing & Direct Loopback")
struct LanDirectTransportTests {
    @Test func lengthPrefixedFramerHandlesPartialCoalescedAndOversizedFrames() throws {
        let p1 = Data("first-opaque-frame".utf8)
        let p2 = Data("second-opaque-frame-with-more-bytes".utf8)
        let encoded1 = try LengthPrefixedFramer.encode(p1)
        let encoded2 = try LengthPrefixedFramer.encode(p2)

        // Feed 2 coalesced frames split byte-by-byte (extreme partial read + sticky packet).
        var combined = Data()
        combined.append(encoded1)
        combined.append(encoded2)

        var framer = LengthPrefixedFramer()
        var recovered: [Data] = []
        for idx in combined.indices {
            let chunk = Data([combined[idx]])
            recovered.append(contentsOf: try framer.appendAndExtract(chunk))
        }
        #expect(recovered == [p1, p2])

        // Header claiming 100 KB (> 64 KB limit) must throw .frameTooLarge.
        var maliciousHeader = Data()
        var badLen = UInt32(100_000).bigEndian
        Swift.withUnsafeBytes(of: &badLen) { maliciousHeader.append(contentsOf: $0) }
        maliciousHeader.append(Data(repeating: 0x00, count: 16))

        #expect(throws: TransportError.frameTooLarge(actual: 100_000, maxAllowed: RelayEnvelope.maxFrameBytes)) {
            _ = try framer.appendAndExtract(maliciousHeader)
        }
    }

    @Test func roomHashObfuscatesPlainRoomPasscode() {
        let secretRoom = "TopSecretPasscode-2026"
        let hash1 = LanDirectTransport.computeRoomHash(secretRoom)
        let hash2 = LanDirectTransport.computeRoomHash(secretRoom)
        let otherHash = LanDirectTransport.computeRoomHash("OtherRoom")

        #expect(hash1 == hash2)
        #expect(hash1 != otherHash)
        #expect(hash1.count == 16)
        #expect(!hash1.contains("TopSecret"))
    }

    @Test func directLoopbackExchangeBetweenTwoLanNodes() async throws {
        let alice = LanDirectTransport(enableBonjour: false)
        let bob = LanDirectTransport(enableBonjour: false)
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

        try await alice.start(roomId: "lan-room", localPeerId: "alice")
        try await bob.start(roomId: "lan-room", localPeerId: "bob")

        let bobPort = try #require(await bob.listeningPort)
        try await alice.connectDirect(host: "127.0.0.1", port: bobPort, remotePeerId: "bob")

        _ = try await bobCollector.waitFor {
            if case .routeChanged(let peerId, let route) = $0 {
                return peerId == "alice" && route == .lanDirect
            }
            return false
        }

        let payload = Data([0x01, 0x02, 0x03, 0xFE, 0xFF])
        try await alice.send(TransportFrame(
            roomId: "lan-room",
            fromPeerId: "alice",
            toPeerId: "bob",
            kind: .callSignal,
            payload: payload
        ))

        let bobReceived = try await bobCollector.waitFor {
            if case .frameReceived = $0 { return true }
            return false
        }
        guard case .frameReceived(let frame) = bobReceived else {
            Issue.record("Expected frameReceived on Bob")
            return
        }
        #expect(frame.fromPeerId == "alice")
        #expect(frame.kind == .callSignal)
        #expect(frame.payload == payload)

        // Reply in reverse direction over the same direct socket.
        let reply = Data("direct-reply-bytes".utf8)
        try await bob.send(TransportFrame(
            roomId: "lan-room",
            fromPeerId: "bob",
            toPeerId: "alice",
            kind: .chat,
            payload: reply
        ))
        let aliceReceived = try await aliceCollector.waitFor {
            if case .frameReceived = $0 { return true }
            return false
        }
        guard case .frameReceived(let replyFrame) = aliceReceived else {
            Issue.record("Expected reply frameReceived on Alice")
            return
        }
        #expect(replyFrame.payload == reply)
    }
}
