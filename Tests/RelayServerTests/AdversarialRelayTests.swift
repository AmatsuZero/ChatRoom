import Foundation
import RelayServerLib
import RelayWireContract
import Testing

@Suite("RelayServer Adversarial Demo Modes & Guardrails")
struct AdversarialRelayTests {
    @Test func snoopRecordsMetadataAndOpaquePayloadWithoutDecrypting() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }

        await server.setAdversarialConfig(AdversarialConfig(snoopEnabled: true))

        let alice = TestWSClient(port: port)
        let bob = TestWSClient(port: port)
        defer {
            alice.close()
            bob.close()
        }

        try await alice.send(RelayEnvelope(type: .join, roomId: "room-snoop", fromPeerId: "alice"))
        try await bob.send(RelayEnvelope(type: .join, roomId: "room-snoop", fromPeerId: "bob"))
        _ = try await bob.receiveUntil { $0.type == .peerList && ($0.peers?.count == 2) }

        let opaqueBytes = Data((0..<256).map { UInt8($0 & 0xFF) })
        try await alice.send(
            RelayEnvelope(
                type: .relayFrame,
                roomId: "room-snoop",
                fromPeerId: "alice",
                toPeerId: "bob",
                frameKind: .chat,
                payloadBase64: opaqueBytes.base64EncodedString()
            )
        )

        _ = try await bob.receiveUntil { $0.type == .relayFrame }

        let records = await server.snoopRecords()
        #expect(records.count == 1)
        let rec = try #require(records.first)
        #expect(rec.roomId == "room-snoop")
        #expect(rec.fromPeerId == "alice")
        #expect(rec.toPeerId == "bob")
        #expect(rec.frameKind == .chat)
        #expect(rec.payloadByteCount == 256)
    }

    @Test func tamperFlipsExactlyOneBitAndReplayReinjectsLastValidChatFrame() async throws {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }

        let alice = TestWSClient(port: port)
        let bob = TestWSClient(port: port)
        defer {
            alice.close()
            bob.close()
        }

        try await alice.send(RelayEnvelope(type: .join, roomId: "room-adv", fromPeerId: "alice"))
        try await bob.send(RelayEnvelope(type: .join, roomId: "room-adv", fromPeerId: "bob"))
        _ = try await bob.receiveUntil { $0.type == .peerList && ($0.peers?.count == 2) }

        // 1. Send a genuine JSON chat envelope containing an opaque base64 ciphertext field.
        let origCipher = Data(repeating: 0xAA, count: 64)
        let jsonPayload = try JSONSerialization.data(withJSONObject: [
            "sequence": 0,
            "ciphertext": origCipher.base64EncodedString()
        ])
        let validB64 = jsonPayload.base64EncodedString()
        try await alice.send(
            RelayEnvelope(
                type: .relayFrame,
                roomId: "room-adv",
                fromPeerId: "alice",
                toPeerId: "bob",
                frameKind: .chat,
                payloadBase64: validB64
            )
        )
        let deliveredValid = try await bob.receiveUntil { $0.type == .relayFrame }
        #expect(deliveredValid.payloadBase64 == validB64)

        // 2. Enable one-shot tamper -> next chat frame has exactly 1 bit flipped inside ciphertext.
        await server.setAdversarialConfig(AdversarialConfig(tamperNextChatFrame: true))
        try await alice.send(
            RelayEnvelope(
                type: .relayFrame,
                roomId: "room-adv",
                fromPeerId: "alice",
                toPeerId: "bob",
                frameKind: .chat,
                payloadBase64: validB64
            )
        )
        let deliveredTampered = try await bob.receiveUntil { $0.type == .relayFrame }
        let tamperedRaw = try #require(Data(base64Encoded: deliveredTampered.payloadBase64 ?? ""))
        let tamperedJSON = try #require(JSONSerialization.jsonObject(with: tamperedRaw) as? [String: Any])
        let tamperedCipherB64 = try #require(tamperedJSON["ciphertext"] as? String)
        let tamperedCipher = try #require(Data(base64Encoded: tamperedCipherB64))
        #expect(tamperedCipher.count == origCipher.count)

        let bitDiffCount = zip(origCipher, tamperedCipher).reduce(0) { acc, pair in
            acc + (pair.0 ^ pair.1).nonzeroBitCount
        }
        #expect(bitDiffCount == 1)

        // Tamper flag auto-reset after one frame.
        #expect(await server.currentAdversarialConfig().tamperNextChatFrame == false)

        // 3. Trigger replay via loopback admin_config -> Bob receives exact original validB64 again.
        try await alice.send(
            RelayEnvelope(
                type: .adminConfig,
                roomId: "room-adv",
                fromPeerId: "alice",
                adminConfig: AdversarialConfig(replayLastChatFrame: true)
            )
        )
        let replayed = try await bob.receiveUntil { $0.type == .relayFrame }
        #expect(replayed.payloadBase64 == validB64)
    }

    @Test func mitmHookTransformsHandshakeFramesAndAdminConfigBlockedWhenSecurityLabDisabled() async throws {
        // Part A: SecurityLab disabled -> admin_config MUST be rejected.
        let prodServer = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: false))
        let prodPort = try await prodServer.start()
        defer { Task { await prodServer.stop() } }

        let client = TestWSClient(port: prodPort)
        defer { client.close() }
        try await client.send(
            RelayEnvelope(
                type: .adminConfig,
                roomId: "room-prod",
                fromPeerId: "attacker",
                adminConfig: AdversarialConfig(snoopEnabled: true)
            )
        )
        let unauth = try await client.receiveUntil { $0.type == .error }
        #expect(unauth.errorCode == RelayErrorCode.adminUnauthorized.rawValue)
        #expect(await prodServer.currentAdversarialConfig().snoopEnabled == false)

        // Part B: Injected MitmFrameRewriter transforms handshake frames cleanly.
        let labServer = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let labPort = try await labServer.start()
        defer { Task { await labServer.stop() } }

        let forgedPayload = Data("MITM_SUBSTITUTED_KEY".utf8).base64EncodedString()
        await labServer.setMitmRewriter { env in
            RelayEnvelope(
                type: env.type,
                roomId: env.roomId,
                fromPeerId: env.fromPeerId,
                toPeerId: env.toPeerId,
                frameKind: env.frameKind,
                payloadBase64: forgedPayload,
                tsMs: env.tsMs
            )
        }
        await labServer.setAdversarialConfig(AdversarialConfig(mitmKeySubstitutionEnabled: true))

        let alice = TestWSClient(port: labPort)
        let bob = TestWSClient(port: labPort)
        defer {
            alice.close()
            bob.close()
        }
        try await alice.send(RelayEnvelope(type: .join, roomId: "room-mitm", fromPeerId: "alice"))
        try await bob.send(RelayEnvelope(type: .join, roomId: "room-mitm", fromPeerId: "bob"))
        _ = try await bob.receiveUntil { $0.type == .peerList && ($0.peers?.count == 2) }

        try await alice.send(
            RelayEnvelope(
                type: .relayFrame,
                roomId: "room-mitm",
                fromPeerId: "alice",
                toPeerId: "bob",
                frameKind: .handshake,
                payloadBase64: Data("REAL_ALICE_KEY".utf8).base64EncodedString()
            )
        )
        let received = try await bob.receiveUntil { $0.type == .relayFrame }
        #expect(received.payloadBase64 == forgedPayload)
    }
}
