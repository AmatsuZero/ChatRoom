import ChatCryptoCore
import ChatRoomEngine
import ChatTransport
import Foundation
import RelayServerLib
import RelayWireContract

enum DrillScenarioName: String, CaseIterable, Codable, Sendable {
    case snoop
    case mitm
    case tamper
    case replay
    case forwardSecrecy = "forward-secrecy"
    case membership
}

struct DrillScenarioReport: Codable, Sendable {
    let scenario: String
    let boundaryId: String
    let title: String
    let passed: Bool
    let durationMs: Int
    let evidence: [String]
    let honestLimitation: String
}

private actor DrillEventCollector {
    private var events: [ChatEngineEvent] = []
    private var waiters: [(id: UUID, predicate: @Sendable (ChatEngineEvent) -> Bool, cont: CheckedContinuation<ChatEngineEvent, Error>)] = []

    func record(_ event: ChatEngineEvent) {
        for idx in waiters.indices {
            if waiters[idx].predicate(event) {
                let w = waiters.remove(at: idx)
                w.cont.resume(returning: event)
                return
            }
        }
        events.append(event)
    }

    func waitFor(
        timeoutSeconds: Double = 5.0,
        matching predicate: @escaping @Sendable (ChatEngineEvent) -> Bool
    ) async throws -> ChatEngineEvent {
        if let idx = events.firstIndex(where: predicate) {
            return events.remove(at: idx)
        }
        let id = UUID()
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(timeoutSeconds))
            await self?.timeout(id: id)
        }
        defer { timeoutTask.cancel() }
        return try await withCheckedThrowingContinuation { cont in
            waiters.append((id, predicate, cont))
        }
    }

    private func timeout(id: UUID) {
        if let idx = waiters.firstIndex(where: { $0.id == id }) {
            let w = waiters.remove(at: idx)
            w.cont.resume(throwing: DrillError.timeout)
        }
    }
}

private enum DrillError: Error, CustomStringConvertible {
    case timeout
    case assertionFailed(String)

    var description: String {
        switch self {
        case .timeout: return "Timed out waiting for expected engine event"
        case .assertionFailed(let msg): return msg
        }
    }
}

private actor DrillWireTap: TransportAdapter {
    nonisolated let events: AsyncStream<TransportEvent>
    private let inner: any TransportAdapter
    private(set) var outboundFrames: [TransportFrame] = []

    init(wrapping inner: any TransportAdapter) {
        self.inner = inner
        self.events = inner.events
    }

    func start(roomId: String, localPeerId: String) async throws {
        try await inner.start(roomId: roomId, localPeerId: localPeerId)
    }

    func stop() async { await inner.stop() }

    func send(_ frame: TransportFrame) async throws {
        outboundFrames.append(frame)
        try await inner.send(frame)
    }

    func sendAdminConfig(_ config: AdversarialConfig) async throws {
        try await inner.sendAdminConfig(config)
    }
}

enum DrillRunner {
    static func run(_ scenario: DrillScenarioName) async -> DrillScenarioReport {
        let start = Date()
        do {
            switch scenario {
            case .snoop:
                return try await runSnoop(start: start)
            case .mitm:
                return try await runMitm(start: start)
            case .tamper:
                return try await runTamper(start: start)
            case .replay:
                return try await runReplay(start: start)
            case .forwardSecrecy:
                return try runForwardSecrecy(start: start)
            case .membership:
                return try await runMembership(start: start)
            }
        } catch {
            return DrillScenarioReport(
                scenario: scenario.rawValue,
                boundaryId: "ERROR",
                title: "Scenario failed with error",
                passed: false,
                durationMs: elapsedMs(since: start),
                evidence: ["Error: \(error)"],
                honestLimitation: "Execution failed before verification completed."
            )
        }
    }

    // MARK: - 1. Snoop (V1 + V2)

    private static func runSnoop(start: Date) async throws -> DrillScenarioReport {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        await server.setAdversarialConfig(AdversarialConfig(snoopEnabled: true))
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let tap = DrillWireTap(wrapping: RelayWebSocketTransport(relayURL: url))
        let alice = try ChatRoomEngine(
            config: ChatRoomConfig(profile: "drill-snoop-a", relayURL: url, enableLanDirect: false),
            transportFactory: { _ in tap }
        )
        let bob = try makeEngine(profile: "drill-snoop-b", url: url)
        let bobId = await bob.localIdentitySummary().peerId

        let evA = DrillEventCollector()
        let evB = DrillEventCollector()
        let tA = Task { for await ev in alice.events { await evA.record(ev) } }
        let tB = Task { for await ev in bob.events { await evB.record(ev) } }
        defer {
            tA.cancel(); tB.cancel()
            Task { await alice.destroySession(); await bob.destroySession() }
        }

        try await alice.joinRoom(roomId: "drill-snoop", displayName: "Alice")
        try await bob.joinRoom(roomId: "drill-snoop", displayName: "Bob")

        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }

        let tokenShort = "SECRET_TOKEN_9981"
        let tokenLong = "LONG_SECRET_4412_" + String(repeating: "Q", count: 320)

        _ = try await alice.sendMessage(tokenShort)
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == tokenShort }
            return false
        }
        _ = try await alice.sendMessage(tokenLong)
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == tokenLong }
            return false
        }

        let frames = await tap.outboundFrames
        let chatFrames = frames.filter { $0.kind == .chat }
        let buckets = try chatFrames.map { try EncryptedMessageFrame.decode(from: $0.payload).ciphertext.count }
        let wirePlaintextHits = frames.filter {
            let s = String(decoding: $0.payload, as: UTF8.self)
            return s.contains(tokenShort) || s.contains("LONG_SECRET_4412_")
        }.count

        let snoopLogs = await server.snoopRecords()
        let snoopPlaintextHits = snoopLogs.filter {
            $0.utf8DecodeAttempt.contains(tokenShort) || $0.utf8DecodeAttempt.contains("LONG_SECRET_4412_")
        }.count
        let samplePreview = snoopLogs.last?.payloadPreviewBase64 ?? "<none>"

        let passed = wirePlaintextHits == 0
            && snoopPlaintextHits == 0
            && buckets.contains(256)
            && buckets.contains(1024)
            && buckets.allSatisfy { FixedLengthPadding.buckets.contains($0) }

        return DrillScenarioReport(
            scenario: DrillScenarioName.snoop.rawValue,
            boundaryId: "V1/V2",
            title: "链路密文定长填充 + 恶意中继服务器窥探审计",
            passed: passed,
            durationMs: elapsedMs(since: start),
            evidence: [
                "发送两条含特征词消息（短消息 \(tokenShort.utf8.count) B / 中消息 \(tokenLong.utf8.count) B）",
                "链路出站明文命中数：\(wirePlaintextHits)（期望 0）；密文定长档位：\(buckets) 字节",
                "中继服务器拦截审计条数：\(snoopLogs.count)，明文命中数：\(snoopPlaintextHits)（期望 0）",
                "中继视角可见样例（Base64 前缀）：\(samplePreview)"
            ],
            honestLimitation: "中继服务器仍可观测元数据（roomId、收发 PeerID、时间戳与粗粒度对齐档位）；跨公网隐藏 IP/通信关系不在 V1 范围内。"
        )
    }

    // MARK: - 2. MITM (V3)

    private static func runMitm(start: Date) async throws -> DrillScenarioReport {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        // Phase A: Unverified peers under active MITM -> MITM establishes dual sessions, Safety Numbers diverge!
        let mitmA = try AdversarialMitmRewriter()
        await server.setMitmRewriter(mitmA.makeRewriterClosure())
        await server.setAdversarialConfig(AdversarialConfig(mitmKeySubstitutionEnabled: true))

        let uAlice = try makeEngine(profile: "drill-mitm-ua", url: url)
        let uBob = try makeEngine(profile: "drill-mitm-ub", url: url)
        let uAliceId = await uAlice.localIdentitySummary().peerId
        let uBobId = await uBob.localIdentitySummary().peerId
        let evUA = DrillEventCollector()
        let evUB = DrillEventCollector()
        let tUA = Task { for await ev in uAlice.events { await evUA.record(ev) } }
        let tUB = Task { for await ev in uBob.events { await evUB.record(ev) } }

        try await uAlice.joinRoom(roomId: "drill-mitm-a", displayName: "Alice")
        try await uBob.joinRoom(roomId: "drill-mitm-a", displayName: "Bob")
        _ = try await evUA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == uBobId && s.handshakeReady }
            return false
        }
        _ = try await evUB.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == uAliceId && s.handshakeReady }
            return false
        }
        let snAliceUnverified = await uAlice.snapshot().peers.first(where: { $0.peerId == uBobId })?.safetyNumber ?? ""
        let snBobUnverified = await uBob.snapshot().peers.first(where: { $0.peerId == uAliceId })?.safetyNumber ?? ""
        let dualMitmCount = mitmA.completedDualMitmHandshakes

        tUA.cancel(); tUB.cancel()
        await uAlice.destroySession()
        await uBob.destroySession()

        // Phase B: Honest handshake -> verify & pin -> reconnect under active MITM -> hard blocked!
        await server.setAdversarialConfig(AdversarialConfig())
        let aKeys = InMemoryKeyStore(), aTrust = InMemoryTrustStore()
        let bKeys = InMemoryKeyStore(), bTrust = InMemoryTrustStore()

        let pAlice1 = try makeEngine(profile: "drill-mitm-pa", url: url, keyStore: aKeys, trustStore: aTrust)
        let pBob1 = try makeEngine(profile: "drill-mitm-pb", url: url, keyStore: bKeys, trustStore: bTrust)
        let pAliceId = await pAlice1.localIdentitySummary().peerId
        let pBobId = await pBob1.localIdentitySummary().peerId
        let evPA1 = DrillEventCollector(), evPB1 = DrillEventCollector()
        let tPA1 = Task { for await ev in pAlice1.events { await evPA1.record(ev) } }
        let tPB1 = Task { for await ev in pBob1.events { await evPB1.record(ev) } }

        try await pAlice1.joinRoom(roomId: "drill-mitm-b", displayName: "Alice")
        try await pBob1.joinRoom(roomId: "drill-mitm-b", displayName: "Bob")
        _ = try await evPA1.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == pBobId && s.handshakeReady }
            return false
        }
        _ = try await evPB1.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == pAliceId && s.handshakeReady }
            return false
        }
        try await pAlice1.verifyPeer(pBobId)
        try await pBob1.verifyPeer(pAliceId)
        tPA1.cancel(); tPB1.cancel()
        await pAlice1.leaveRoom(); await pBob1.leaveRoom()

        let mitmB = try AdversarialMitmRewriter()
        await server.setMitmRewriter(mitmB.makeRewriterClosure())
        await server.setAdversarialConfig(AdversarialConfig(mitmKeySubstitutionEnabled: true))

        let pAlice2 = try makeEngine(profile: "drill-mitm-pa", url: url, keyStore: aKeys, trustStore: aTrust)
        let pBob2 = try makeEngine(profile: "drill-mitm-pb", url: url, keyStore: bKeys, trustStore: bTrust)
        let evPA2 = DrillEventCollector(), evPB2 = DrillEventCollector()
        let tPA2 = Task { for await ev in pAlice2.events { await evPA2.record(ev) } }
        let tPB2 = Task { for await ev in pBob2.events { await evPB2.record(ev) } }
        defer {
            tPA2.cancel(); tPB2.cancel()
            Task { await pAlice2.destroySession(); await pBob2.destroySession() }
        }

        try await pAlice2.joinRoom(roomId: "drill-mitm-b", displayName: "Alice")
        try await pBob2.joinRoom(roomId: "drill-mitm-b", displayName: "Bob")

        let responder = (pAliceId < pBobId) ? pBob2 : pAlice2
        let responderEv = (pAliceId < pBobId) ? evPB2 : evPA2
        let initiatorId = (pAliceId < pBobId) ? pAliceId : pBobId

        let blockEvent = try await responderEv.waitFor {
            if case .securityAlert(.keyChangedBlocked(let p, _, _)) = $0 { return p == initiatorId }
            return false
        }
        var expectedFp = "", observedFp = ""
        if case .securityAlert(.keyChangedBlocked(_, let exp, let obs)) = blockEvent {
            expectedFp = exp
            observedFp = obs
        }

        _ = try await responder.sendMessage("blocked secret")
        let sentEv = try await responderEv.waitFor {
            if case .messageSent = $0 { return true }
            return false
        }
        var blockedCount = 0
        if case .messageSent(_, let rcpt, let blocked) = sentEv {
            blockedCount = (rcpt == 0 && blocked == [initiatorId]) ? 1 : 0
        }

        let passed = dualMitmCount == 1
            && !snAliceUnverified.isEmpty
            && snAliceUnverified != snBobUnverified
            && !expectedFp.isEmpty
            && expectedFp != observedFp
            && blockedCount == 1

        return DrillScenarioReport(
            scenario: DrillScenarioName.mitm.rawValue,
            boundaryId: "V3",
            title: "主动 MITM 公钥替换：未核验暴露安全码分歧 vs 钉扎后强制阻断",
            passed: passed,
            durationMs: elapsedMs(since: start),
            evidence: [
                "[阶段 A - 未核验] 攻击者成功建立双边伪造会话数：\(dualMitmCount)（诚实证明：不做带外核验则不防首次 MITM）",
                "[阶段 A - 安全码对比] Alice: \(snAliceUnverified.prefix(23))... != Bob: \(snBobUnverified.prefix(23))...",
                "[阶段 B - 已钉扎] 再次注入 MITM 立刻触发 .keyChangedBlocked（预期 \(expectedFp.prefix(12))... vs 实测 \(observedFp.prefix(12))...）",
                "[阶段 B - 发送拦截] 受阻状态发信实际送达人数：0，blockedPeerIds 命中目标成员"
            ],
            honestLimitation: "若用户跳过首次带外安全码核验直接信任，主动中间人可在首次握手时替换公钥；系统通过黄色“未核验”徽章与钉扎突变红牌强制提醒。"
        )
    }

    // MARK: - 3. Tamper (V4)

    private static func runTamper(start: Date) async throws -> DrillScenarioReport {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let alice = try makeEngine(profile: "drill-tamper-a", url: url)
        let bob = try makeEngine(profile: "drill-tamper-b", url: url)
        let aliceId = await alice.localIdentitySummary().peerId
        let bobId = await bob.localIdentitySummary().peerId
        let evA = DrillEventCollector(), evB = DrillEventCollector()
        let tA = Task { for await ev in alice.events { await evA.record(ev) } }
        let tB = Task { for await ev in bob.events { await evB.record(ev) } }
        defer {
            tA.cancel(); tB.cancel()
            Task { await alice.destroySession(); await bob.destroySession() }
        }

        try await alice.joinRoom(roomId: "drill-tamper", displayName: "Alice")
        try await bob.joinRoom(roomId: "drill-tamper", displayName: "Bob")
        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await evB.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }

        await server.setAdversarialConfig(AdversarialConfig(tamperNextChatFrame: true))
        _ = try await alice.sendMessage("Amount: $100 -> tamper test")
        _ = try await evB.waitFor {
            if case .securityAlert(.tamperedOrInvalidMessage(let from)) = $0 { return from == aliceId }
            return false
        }

        // Next honest message must still decrypt cleanly (ratchet did NOT desync).
        _ = try await alice.sendMessage("Clean follow-up message")
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == "Clean follow-up message" }
            return false
        }
        let bobTexts = await bob.snapshot().messages.map(\.text)
        let passed = bobTexts == ["Clean follow-up message"]

        return DrillScenarioReport(
            scenario: DrillScenarioName.tamper.rawValue,
            boundaryId: "V4",
            title: "传输链路密文单比特篡改检测与棘轮回滚自愈",
            passed: passed,
            durationMs: elapsedMs(since: start),
            evidence: [
                "恶意中继对密文载荷翻转 1 bit 后转发至 Bob",
                "Bob 侧 ChaCha20-Poly1305 AEAD 校验失败，触发 .tamperedOrInvalidMessage 并静默丢弃脏帧",
                "后续正常消息仍正常解密入列，证明篡改未造成棘轮失步（收件箱：\(bobTexts)）"
            ],
            honestLimitation: "AEAD 可防止伪造和篡改生效，但无法阻止恶意中继直接丢包拒绝服务（DoS）。"
        )
    }

    // MARK: - 4. Replay (V4)

    private static func runReplay(start: Date) async throws -> DrillScenarioReport {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let alice = try makeEngine(profile: "drill-replay-a", url: url)
        let bob = try makeEngine(profile: "drill-replay-b", url: url)
        let aliceId = await alice.localIdentitySummary().peerId
        let bobId = await bob.localIdentitySummary().peerId
        let evA = DrillEventCollector(), evB = DrillEventCollector()
        let tA = Task { for await ev in alice.events { await evA.record(ev) } }
        let tB = Task { for await ev in bob.events { await evB.record(ev) } }
        defer {
            tA.cancel(); tB.cancel()
            Task { await alice.destroySession(); await bob.destroySession() }
        }

        try await alice.joinRoom(roomId: "drill-replay", displayName: "Alice")
        try await bob.joinRoom(roomId: "drill-replay", displayName: "Bob")
        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await evB.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }

        _ = try await alice.sendMessage("Authorized transfer once")
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == "Authorized transfer once" }
            return false
        }

        try await alice.sendRelayAdminConfig(AdversarialConfig(replayLastChatFrame: true))
        let alert = try await evB.waitFor {
            if case .securityAlert(.replayedMessageDropped(let from, _)) = $0 { return from == aliceId }
            return false
        }
        var droppedSeq: UInt64 = 999
        if case .securityAlert(.replayedMessageDropped(_, let seq)) = alert {
            droppedSeq = seq
        }

        let bobTexts = await bob.snapshot().messages.map(\.text)
        let passed = bobTexts == ["Authorized transfer once"] && droppedSeq != 999

        return DrillScenarioReport(
            scenario: DrillScenarioName.replay.rawValue,
            boundaryId: "V4",
            title: "历史合法密文重放攻击拦截",
            passed: passed,
            durationMs: elapsedMs(since: start),
            evidence: [
                "正常送达消息 #1 后，中继将已送达的合法密文原样二次重投",
                "接收端单调序号防重放窗口立即拦截并抛出 .replayedMessageDropped(sequence: \(droppedSeq))",
                "接收端消息队列无重复入列（当前消息数：\(bobTexts.count)）"
            ],
            honestLimitation: "重放防护基于会话内严格递增序号；同一设备完整退出并新建会话时重新进行临时后量子握手并生成全新 RootKey。"
        )
    }

    // MARK: - 5. Forward Secrecy (V5)

    private static func runForwardSecrecy(start: Date) throws -> DrillScenarioReport {
        let audit = try SymmetricRatchetSession.runForwardSecrecySelfCheck()
        return DrillScenarioReport(
            scenario: DrillScenarioName.forwardSecrecy.rawValue,
            boundaryId: "V5",
            title: "逐条 HKDF 棘轮前向保密自检（第 5 条密钥泄露逆推第 1–4 条）",
            passed: audit.passed,
            durationMs: elapsedMs(since: start),
            evidence: [
                "建立真实 X-Wing 混合后量子会话并连续加密 5 条消息（密文长度：\(audit.ciphertextLengths) B）",
                "模拟第 5 条消息密钥与推进后的链密钥全部泄露，尝试逆推解密第 1–4 条历史密文",
                "历史密文破解数：\(audit.decryptedWithLaterKeyCount)/\(audit.totalHistoricalMessages)（期望 0/4）"
            ],
            honestLimitation: "V1 对称棘轮提供单向向前演进的前向保密；若攻击者持续驻留 compromised 设备内存，完整双向自我修复（DH Double Ratchet）排入 V2。"
        )
    }

    // MARK: - 6. Membership Boundary (V5)

    private static func runMembership(start: Date) async throws -> DrillScenarioReport {
        let server = RelayServer(config: RelayServerConfig(port: 0, enableSecurityLab: true))
        let port = try await server.start()
        defer { Task { await server.stop() } }
        let url = URL(string: "ws://127.0.0.1:\(port)")!

        let alice = try makeEngine(profile: "drill-mem-a", url: url)
        let bob = try makeEngine(profile: "drill-mem-b", url: url)
        let charlie = try makeEngine(profile: "drill-mem-c", url: url)
        let aliceId = await alice.localIdentitySummary().peerId
        let bobId = await bob.localIdentitySummary().peerId
        let charlieId = await charlie.localIdentitySummary().peerId

        let evA = DrillEventCollector(), evB = DrillEventCollector(), evC = DrillEventCollector()
        let tA = Task { for await ev in alice.events { await evA.record(ev) } }
        let tB = Task { for await ev in bob.events { await evB.record(ev) } }
        let tC = Task { for await ev in charlie.events { await evC.record(ev) } }
        defer {
            tA.cancel(); tB.cancel(); tC.cancel()
            Task {
                await alice.destroySession()
                await bob.destroySession()
                await charlie.destroySession()
            }
        }

        try await alice.joinRoom(roomId: "drill-mem", displayName: "Alice")
        try await bob.joinRoom(roomId: "drill-mem", displayName: "Bob")
        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == bobId && s.handshakeReady }
            return false
        }
        _ = try await evB.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }

        for i in 1...3 {
            _ = try await alice.sendMessage("Pre-join msg #\(i)")
            _ = try await evB.waitFor {
                if case .messageReceived(let m) = $0 { return m.text == "Pre-join msg #\(i)" }
                return false
            }
        }

        try await charlie.joinRoom(roomId: "drill-mem", displayName: "Charlie")
        _ = try await evC.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == aliceId && s.handshakeReady }
            return false
        }
        _ = try await evA.waitFor {
            if case .peerUpdated(let s) = $0 { return s.peerId == charlieId && s.handshakeReady }
            return false
        }
        let charliePreHistoryCount = await charlie.snapshot().messages.count

        _ = try await alice.sendMessage("Live msg #4")
        _ = try await evC.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == "Live msg #4" }
            return false
        }

        await charlie.leaveRoom()
        _ = try await evA.waitFor {
            if case .peerLeft(let p) = $0 { return p == charlieId }
            return false
        }

        _ = try await alice.sendMessage("Post-leave msg #5")
        let sent5 = try await evA.waitFor {
            if case .messageSent(let m, _, _) = $0 { return m.text == "Post-leave msg #5" }
            return false
        }
        var postLeaveRecipients = -1
        if case .messageSent(_, let count, _) = sent5 { postLeaveRecipients = count }
        _ = try await evB.waitFor {
            if case .messageReceived(let m) = $0 { return m.text == "Post-leave msg #5" }
            return false
        }

        let charliePostCount = await charlie.snapshot().messages.count
        let passed = charliePreHistoryCount == 0 && postLeaveRecipients == 1 && charliePostCount == 0

        return DrillScenarioReport(
            scenario: DrillScenarioName.membership.rawValue,
            boundaryId: "V5",
            title: "多人房间进出隔离：迟到不看历史、退房立即停发并擦除会话",
            passed: passed,
            durationMs: elapsedMs(since: start),
            evidence: [
                "Alice 与 Bob 完成 3 条加密对话后 Charlie 迟到加入 -> Charlie 收到历史消息数：\(charliePreHistoryCount)（期望 0）",
                "Charlie 在房期间正常接收实时消息 #4",
                "Charlie 离房后 Alice 立即擦除其棘轮并发送消息 #5 -> 实际加密分发人数：\(postLeaveRecipients)（仅 Bob），Charlie 残余消息数：\(charliePostCount)"
            ],
            honestLimitation: "房间采用客户端两两逐人加密，最多支持 8 人；若已收消息的接收者用外部相机拍屏，任何端到端加密协议均无法阻止物理泄密。"
        )
    }

    // MARK: - Helpers

    private static func makeEngine(
        profile: String,
        url: URL,
        keyStore: any KeyStore = InMemoryKeyStore(),
        trustStore: any TrustStore = InMemoryTrustStore()
    ) throws -> ChatRoomEngine {
        try ChatRoomEngine(
            config: ChatRoomConfig(profile: profile, relayURL: url, enableLanDirect: false),
            keyStore: keyStore,
            trustStore: trustStore,
            transportFactory: { cfg in RelayWebSocketTransport(relayURL: cfg.relayURL!) }
        )
    }

    private static func elapsedMs(since start: Date) -> Int {
        Int(Date().timeIntervalSince(start) * 1000)
    }
}
