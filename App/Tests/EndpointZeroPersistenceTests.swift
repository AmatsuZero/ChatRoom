import ChatCryptoCore
import ChatRoomApp
import ChatRoomEngine
import ChatTransport
import Foundation
import RelayServerLib
import Testing

@Suite("Endpoint Zero-Persistence Verification (V6)")
struct EndpointZeroPersistenceTests {
    @Test func v6ConversationLeavesZeroPlaintextResidueAfterDestroySession() async throws {
        let marker = "ZERO_PERSIST_MARKER_7742_\(UUID().uuidString.prefix(8))"

        let server = RelayServer(config: RelayServerConfig(port: 0))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let alice = try ChatRoomEngine(
            config: ChatRoomConfig(profile: "v6-alice", relayURL: url, enableLanDirect: false),
            transportFactory: { RelayWebSocketTransport(relayURL: $0.relayURL!) }
        )
        let bob = try ChatRoomEngine(
            config: ChatRoomConfig(profile: "v6-bob", relayURL: url, enableLanDirect: false),
            transportFactory: { RelayWebSocketTransport(relayURL: $0.relayURL!) }
        )
        let bobId = await bob.localIdentitySummary().peerId

        let handshakeReady = Task<Void, Error> {
            for await event in alice.events {
                if case .peerUpdated(let s) = event, s.peerId == bobId, s.handshakeReady {
                    return
                }
            }
        }
        let bobReceivedMarker = Task<Void, Error> {
            for await event in bob.events {
                if case .messageReceived(let msg) = event, msg.text.contains(marker) {
                    return
                }
            }
        }

        try await alice.joinRoom(roomId: "v6-zero-persist", displayName: "Alice")
        try await bob.joinRoom(roomId: "v6-zero-persist", displayName: "Bob")

        try await handshakeReady.value
        _ = try await alice.sendMessage("Confidential payload \(marker)")
        try await bobReceivedMarker.value

        // Destroy both sessions -> memory stores and ratchets must be completely wiped.
        await alice.destroySession()
        await bob.destroySession()

        let aliceSnap = await alice.snapshot()
        let bobSnap = await bob.snapshot()
        #expect(aliceSnap.messages.isEmpty)
        #expect(aliceSnap.peers.isEmpty)
        #expect(bobSnap.messages.isEmpty)
        #expect(bobSnap.peers.isEmpty)

        // Recursively scan tmp, Documents, Caches, and UserDefaults.standard -> MUST find 0 occurrences.
        let report = SandboxZeroPersistenceScanner.scan(forMarker: marker)
        #expect(report.passed)
        #expect(report.markerFoundCount == 0)
    }

    @Test func scannerDetectsLeakedPlaintextCanaryAsNegativeControl() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("chatroom-v6-control-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let canary = "CANARY_LEAK_CHECK_9911"
        let leakFile = tempDir.appendingPathComponent("accidental-log.txt")
        try Data("leaked: \(canary)".utf8).write(to: leakFile)

        let detected = SandboxZeroPersistenceScanner.scan(
            forMarker: canary,
            directories: [tempDir]
        )
        #expect(!detected.passed)
        #expect(detected.markerFoundCount == 1)
    }
}
