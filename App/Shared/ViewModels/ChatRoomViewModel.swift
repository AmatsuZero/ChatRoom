import ChatCryptoCore
import ChatRoomEngine
import ChatTransport
import Foundation
import Observation
import OSLog
import RelayWireContract

public enum EphemeralTTLPreset: String, CaseIterable, Identifiable, Sendable {
    case off = "关闭"
    case thirtySeconds = "30 秒"
    case fiveMinutes = "5 分钟"

    public var id: String { rawValue }

    public var seconds: TimeInterval? {
        switch self {
        case .off: return nil
        case .thirtySeconds: return 30
        case .fiveMinutes: return 300
        }
    }
}

public struct SecurityToast: Identifiable, Equatable, Sendable {
    public let id = UUID()
    public let title: String
    public let detail: String
    public let isCritical: Bool
}

@MainActor
@Observable
public final class ChatRoomViewModel {
    private static let logger = Logger(subsystem: "com.chatroom.app", category: "ChatRoomViewModel")

    public let profile: String

    // Join form state
    public var roomIdInput: String = "demo-room"
    public var displayNameInput: String
    public var relayURLInput: String = "ws://127.0.0.1:8765"
    public var enableLanDirect: Bool = true
    public var ttlPreset: EphemeralTTLPreset = .off

    // Live room state
    public private(set) var isJoined: Bool = false
    public private(set) var isConnecting: Bool = false
    public private(set) var activeRoomId: String?
    public private(set) var localPeerId: String = ""
    public private(set) var localFingerprint: String = ""
    public private(set) var peers: [PeerSessionSummary] = []
    public private(set) var messages: [ChatMessage] = []
    public private(set) var snoopRecords: [SnoopAuditRecord] = []
    public var activeKeyChangeAlert: SecurityAlertEvent?
    public private(set) var recentAlerts: [SecurityToast] = []
    public private(set) var errorMessage: String?

    public var draftText: String = ""
    public var selectedPeerForSafetySheet: PeerSessionSummary?
    public var showingSecurityLab: Bool = false

    private let keyStore: any KeyStore
    private let trustStore: any TrustStore
    private var engine: ChatRoomEngine?
    private var eventTask: Task<Void, Never>?
    private var snoopTask: Task<Void, Never>?
    private var ttlRefreshTask: Task<Void, Never>?

    public init(
        profile: String = "default",
        keyStore: any KeyStore = KeychainKeyStore(),
        trustStore: any TrustStore = KeychainTrustStore()
    ) {
        self.profile = profile
        self.displayNameInput = profile == "default" ? "User" : profile.capitalized
        self.keyStore = keyStore
        self.trustStore = trustStore
    }

    public var hasBlockedPeers: Bool {
        peers.contains {
            if case .keyChanged = $0.trustState { return true }
            return false
        }
    }

    public var allPeersBlocked: Bool {
        !peers.isEmpty && peers.allSatisfy {
            if case .keyChanged = $0.trustState { return true }
            return false
        }
    }

    public var hasUnverifiedPeers: Bool {
        peers.contains {
            if case .unverified = $0.trustState { return true }
            return false
        }
    }

    public var isLocalSecurityLabRelay: Bool {
        guard let url = URL(string: relayURLInput.trimmingCharacters(in: .whitespacesAndNewlines)),
              let host = url.host?.lowercased()
        else { return false }
        return host == "127.0.0.1" || host == "localhost" || host == "::1"
    }

    public func joinRoom() async {
        let trimmedRoom = roomIdInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = displayNameInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedRoom.isEmpty else {
            errorMessage = "请输入房间号或口令。"
            return
        }

        let trimmedRelay = relayURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsedRelayURL: URL? = trimmedRelay.isEmpty ? nil : URL(string: trimmedRelay)
        if !trimmedRelay.isEmpty && parsedRelayURL == nil {
            errorMessage = "中继地址格式无效（例如 ws://127.0.0.1:8765）。"
            return
        }
        if !enableLanDirect && parsedRelayURL == nil {
            errorMessage = "请至少启用局域网直连或填写一个中继服务器地址。"
            return
        }

        errorMessage = nil
        isConnecting = true
        defer { isConnecting = false }

        do {
            let config = ChatRoomConfig(
                profile: profile,
                relayURL: parsedRelayURL,
                enableLanDirect: enableLanDirect,
                ephemeralTTLSeconds: ttlPreset.seconds
            )
            let newEngine = try ChatRoomEngine(
                config: config,
                keyStore: keyStore,
                trustStore: trustStore
            )
            let summary = await newEngine.localIdentitySummary()
            self.localPeerId = summary.peerId
            self.localFingerprint = summary.fingerprint
            self.engine = newEngine

            startListening(to: newEngine)
            try await newEngine.joinRoom(
                roomId: trimmedRoom,
                displayName: trimmedName.isEmpty ? profile : trimmedName
            )
            self.activeRoomId = trimmedRoom
            self.isJoined = true
            Self.logger.info("event=room_joined peer=\(summary.peerId.prefix(8), privacy: .public)")
        } catch {
            self.errorMessage = "加入房间失败：\(error.localizedDescription)"
            Self.logger.error("event=room_join_failed")
        }
    }

    public func sendDraftMessage() async {
        let text = draftText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, let engine else { return }
        draftText = ""
        do {
            _ = try await engine.sendMessage(text)
        } catch {
            errorMessage = "发送失败：\(error.localizedDescription)"
        }
    }

    public func verifyPeer(_ peerId: String) async {
        guard let engine else { return }
        do {
            try await engine.verifyPeer(peerId)
            Self.logger.info("event=peer_verified peer=\(peerId.prefix(8), privacy: .public)")
        } catch {
            errorMessage = "核验钉扎失败：\(error.localizedDescription)"
        }
    }

    public func acceptChangedKeyAndReverify(_ peerId: String) async {
        guard let engine else { return }
        do {
            try await engine.acceptChangedKeyAndReverify(peerId)
            activeKeyChangeAlert = nil
            Self.logger.info("event=peer_key_change_accepted peer=\(peerId.prefix(8), privacy: .public)")
        } catch {
            errorMessage = "重新核验失败：\(error.localizedDescription)"
        }
    }

    public func updateTTLPreset(_ preset: EphemeralTTLPreset) async {
        ttlPreset = preset
        await engine?.updateEphemeralTTL(preset.seconds)
    }

    public func sendRelayAdminConfig(_ config: AdversarialConfig) async {
        guard let engine else { return }
        do {
            try await engine.sendRelayAdminConfig(config)
            Self.logger.info("event=relay_admin_config_sent")
        } catch {
            errorMessage = "中继演练指令发送失败（请确认本地中继已开启 --enable-security-lab）：\(error.localizedDescription)"
        }
    }

    public func leaveRoom() async {
        await engine?.leaveRoom()
        cleanupLocalUIState()
    }

    public func destroySession() async {
        await engine?.destroySession()
        cleanupLocalUIState()
        Self.logger.info("event=session_destroyed")
    }

    public func dismissToast(_ toast: SecurityToast) {
        recentAlerts.removeAll { $0.id == toast.id }
    }

    // MARK: - Event Stream Subscription

    private func startListening(to engine: ChatRoomEngine) {
        eventTask?.cancel()
        snoopTask?.cancel()
        ttlRefreshTask?.cancel()

        eventTask = Task { [weak self] in
            for await event in engine.events {
                guard !Task.isCancelled, let self else { break }
                await self.handleEngineEvent(event)
            }
        }

        snoopTask = Task { [weak self] in
            for await record in engine.snoopEvents {
                guard !Task.isCancelled, let self else { break }
                self.snoopRecords.insert(record, at: 0)
                if self.snoopRecords.count > 100 {
                    self.snoopRecords.removeLast(self.snoopRecords.count - 100)
                }
            }
        }

        ttlRefreshTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled, let self, let engine = self.engine else { break }
                if self.ttlPreset != .off {
                    let snap = await engine.snapshot()
                    self.messages = snap.messages
                }
            }
        }
    }

    private func handleEngineEvent(_ event: ChatEngineEvent) async {
        switch event {
        case .roomJoined(let roomId, let peerId):
            activeRoomId = roomId
            localPeerId = peerId
            isJoined = true

        case .roomLeft:
            cleanupLocalUIState()

        case .peerUpdated(let summary):
            if let idx = peers.firstIndex(where: { $0.peerId == summary.peerId }) {
                peers[idx] = summary
            } else {
                peers.append(summary)
                peers.sort { $0.peerId < $1.peerId }
            }
            if selectedPeerForSafetySheet?.peerId == summary.peerId {
                selectedPeerForSafetySheet = summary
            }

        case .peerLeft(let peerId):
            peers.removeAll { $0.peerId == peerId }
            if selectedPeerForSafetySheet?.peerId == peerId {
                selectedPeerForSafetySheet = nil
            }

        case .messageReceived(let msg):
            messages.append(msg)

        case .messageSent(let msg, let recipientCount, let blockedPeerIds):
            messages.append(msg)
            if !blockedPeerIds.isEmpty {
                appendToast(
                    title: "已阻断向公钥突变成员发送消息",
                    detail: "实际送达 \(recipientCount) 人，\(blockedPeerIds.count) 位成员因公钥变化被强制阻断。",
                    isCritical: true
                )
            }

        case .securityAlert(let alert):
            switch alert {
            case .keyChangedBlocked(let peerId, _, _):
                activeKeyChangeAlert = alert
                appendToast(
                    title: "高危安全告警：对方公钥发生突变",
                    detail: "已强制阻断与 \(peerId.prefix(10))... 的消息收发，请核对新安全码。",
                    isCritical: true
                )
                Self.logger.warning("event=key_changed_blocked peer=\(peerId.prefix(8), privacy: .public)")

            case .invalidHandshakeSignature(let peerId):
                appendToast(
                    title: "握手双签校验失败",
                    detail: "来自 \(peerId.prefix(10))... 的混合签名（Ed25519 + ML-DSA-65）无效，已拒绝建连。",
                    isCritical: true
                )

            case .tamperedOrInvalidMessage(let peerId):
                appendToast(
                    title: "已拦截被篡改的密文帧（V4）",
                    detail: "来自 \(peerId.prefix(10))... 的消息未通过 ChaCha20-Poly1305 完整性质检，已丢弃且棘轮保持同步。",
                    isCritical: true
                )

            case .replayedMessageDropped(let peerId, let seq):
                appendToast(
                    title: "已拦截历史重放攻击（V4）",
                    detail: "来自 \(peerId.prefix(10))... 的重复序号 #\(seq) 被防重放窗口直接丢弃。",
                    isCritical: true
                )
            }

        case .sessionDestroyed:
            cleanupLocalUIState()
        }
    }

    private func appendToast(title: String, detail: String, isCritical: Bool) {
        recentAlerts.insert(SecurityToast(title: title, detail: detail, isCritical: isCritical), at: 0)
        if recentAlerts.count > 6 {
            recentAlerts.removeLast(recentAlerts.count - 6)
        }
    }

    private func cleanupLocalUIState() {
        eventTask?.cancel()
        eventTask = nil
        snoopTask?.cancel()
        snoopTask = nil
        ttlRefreshTask?.cancel()
        ttlRefreshTask = nil
        engine = nil
        isJoined = false
        activeRoomId = nil
        peers = []
        messages = []
        snoopRecords = []
        activeKeyChangeAlert = nil
        selectedPeerForSafetySheet = nil
        draftText = ""
    }
}
