import ChatCryptoCore
import ChatRoomEngine
import ChatTransport
import SwiftUI

public struct ChatRoomView: View {
    @Bindable var viewModel: ChatRoomViewModel

    public init(viewModel: ChatRoomViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationSplitView {
            peerSidebar
        } detail: {
            chatDetailPane
        }
        .sheet(item: $viewModel.selectedPeerForSafetySheet) { peer in
            SafetyNumberSheet(
                peer: peer,
                localFingerprint: viewModel.localFingerprint,
                onVerify: {
                    Task { await viewModel.verifyPeer(peer.peerId) }
                }
            )
        }
        .sheet(isPresented: keyChangeAlertBinding) {
            if case .keyChangedBlocked(let peerId, let expected, let observed) = viewModel.activeKeyChangeAlert {
                KeyChangeAlertView(
                    peerId: peerId,
                    expectedFingerprint: expected,
                    observedFingerprint: observed,
                    safetyNumber: viewModel.peers.first(where: { $0.peerId == peerId })?.safetyNumber,
                    onKeepBlocked: {
                        viewModel.activeKeyChangeAlert = nil
                    },
                    onAcceptAndReverify: {
                        Task { await viewModel.acceptChangedKeyAndReverify(peerId) }
                    }
                )
            }
        }
        .sheet(isPresented: $viewModel.showingSecurityLab) {
            SecurityLabPlaceholderSheet(viewModel: viewModel)
        }
    }

    private var keyChangeAlertBinding: Binding<Bool> {
        Binding(
            get: { viewModel.activeKeyChangeAlert != nil },
            set: { if !$0 { viewModel.activeKeyChangeAlert = nil } }
        )
    }

    // MARK: - Sidebar (Members + Trust & Route Badges)

    private var peerSidebar: some View {
        List {
            Section("本机身份（\(viewModel.profile)）") {
                VStack(alignment: .leading, spacing: 4) {
                    Text(viewModel.displayNameInput)
                        .font(.headline)
                    Text("PeerID: \(viewModel.localPeerId.prefix(16))…")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Text("Ed25519 + ML-DSA-65 · X-Wing")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
            }

            Section("房间成员（\(viewModel.peers.count)）") {
                if viewModel.peers.isEmpty {
                    Text("等待其他成员加入同一房间…")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(viewModel.peers) { peer in
                        PeerRowView(peer: peer) {
                            viewModel.selectedPeerForSafetySheet = peer
                        }
                    }
                }
            }
        }
        .navigationTitle("房间：\(viewModel.activeRoomId ?? "-")")
        #if os(macOS)
        .navigationSplitViewColumnWidth(min: 240, ideal: 270, max: 340)
        #endif
    }

    // MARK: - Detail Pane (Security Banner + Message Stream + Composer)

    private var chatDetailPane: some View {
        VStack(spacing: 0) {
            securityStatusBanner
            toastStack
            messageList
            Divider()
            composerBar
        }
        .toolbar {
            ToolbarItemGroup {
                Menu {
                    ForEach(EphemeralTTLPreset.allCases) { preset in
                        Button {
                            Task { await viewModel.updateTTLPreset(preset) }
                        } label: {
                            if viewModel.ttlPreset == preset {
                                Label(preset.rawValue, systemImage: "checkmark")
                            } else {
                                Text(preset.rawValue)
                            }
                        }
                    }
                } label: {
                    Label("阅后即焚：\(viewModel.ttlPreset.rawValue)", systemImage: "flame")
                }

                Button {
                    viewModel.showingSecurityLab = true
                } label: {
                    Label("Security Lab", systemImage: "waveform.path.ecg.rectangle")
                }

                Button(role: .destructive) {
                    Task { await viewModel.destroySession() }
                } label: {
                    Label("一键销毁会话", systemImage: "trash.fill")
                }
            }
        }
    }

    @ViewBuilder
    private var securityStatusBanner: some View {
        if viewModel.hasBlockedPeers {
            HStack(spacing: 10) {
                Image(systemName: "hand.raised.fill")
                    .foregroundStyle(.white)
                VStack(alignment: .leading, spacing: 2) {
                    Text("公钥突变 · 已强制阻断受影响成员的加解密")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("检测到已钉扎成员身份密钥变化，可能遭遇 MITM 攻击或对方重装设备。点击成员核对新安全码前绝不发信。")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.9))
                }
                Spacer()
            }
            .padding(12)
            .background(Color.red)
        } else if viewModel.hasUnverifiedPeers {
            HStack(spacing: 10) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("未核验安全码 · 无法排除中间人窃听")
                        .font(.subheadline.weight(.semibold))
                    Text("当前传输已使用 X-Wing 混合后量子加密，但在通过带外核对 60 位安全码并钉扎公钥前，无法证明对方未被中间人替换。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let firstUnverified = viewModel.peers.first(where: {
                    if case .unverified = $0.trustState { return true }
                    return false
                }) {
                    Button("立即核验") {
                        viewModel.selectedPeerForSafetySheet = firstUnverified
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(12)
            .background(Color.orange.opacity(0.12))
        } else if !viewModel.peers.isEmpty {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.shield.fill")
                    .foregroundStyle(.green)
                Text("已核验 · 端到端混合后量子加密（所有在线成员均已钉扎公钥）")
                    .font(.subheadline.weight(.medium))
                Spacer()
            }
            .padding(10)
            .background(Color.green.opacity(0.10))
        }
    }

    @ViewBuilder
    private var toastStack: some View {
        if !viewModel.recentAlerts.isEmpty {
            VStack(spacing: 6) {
                ForEach(viewModel.recentAlerts) { toast in
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: toast.isCritical ? "shield.slash.fill" : "info.circle.fill")
                            .foregroundStyle(toast.isCritical ? .red : .blue)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(toast.title)
                                .font(.caption.weight(.semibold))
                            Text(toast.detail)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            viewModel.dismissToast(toast)
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(10)
                    .background(
                        (toast.isCritical ? Color.red : Color.blue).opacity(0.08),
                        in: RoundedRectangle(cornerRadius: 8)
                    )
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 8)
        }
    }

    private var messageList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    if viewModel.messages.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "bubble.left.and.exclamationmark.bubble.right")
                                .font(.largeTitle)
                                .foregroundStyle(.tertiary)
                            Text("纯内存临时会话 · 离开或销毁后零本地落盘")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.top, 60)
                    }

                    ForEach(viewModel.messages) { message in
                        MessageBubbleView(
                            message: message,
                            senderLabel: senderDisplayName(for: message)
                        )
                        .id(message.id)
                    }
                }
                .padding(16)
            }
            .onChange(of: viewModel.messages.count) { _, _ in
                if let last = viewModel.messages.last {
                    withAnimation {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
        }
    }

    private var composerBar: some View {
        HStack(spacing: 10) {
            TextField(
                viewModel.allPeersBlocked
                    ? "所有成员公钥突变受阻，请先重新核验安全码"
                    : "输入加密消息（已关闭自动纠错缓存）…",
                text: $viewModel.draftText
            )
            .textFieldStyle(.roundedBorder)
            .autocorrectionDisabled(true)
            .disabled(viewModel.allPeersBlocked)
            .onSubmit {
                Task { await viewModel.sendDraftMessage() }
            }

            Button {
                Task { await viewModel.sendDraftMessage() }
            } label: {
                Label("发送", systemImage: "paperplane.fill")
            }
            .buttonStyle(.borderedProminent)
            .disabled(
                viewModel.allPeersBlocked
                    || viewModel.draftText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            )
        }
        .padding(12)
    }

    private func senderDisplayName(for message: ChatMessage) -> String {
        if message.isOutgoing {
            return "\(viewModel.displayNameInput)（我）"
        }
        if let peer = viewModel.peers.first(where: { $0.peerId == message.senderPeerId }),
           let name = peer.displayName, !name.isEmpty {
            return name
        }
        return String(message.senderPeerId.prefix(10)) + "…"
    }
}

private struct PeerRowView: View {
    let peer: PeerSessionSummary
    let onTapVerify: () -> Void

    var body: some View {
        Button(action: onTapVerify) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text(peer.displayName ?? String(peer.peerId.prefix(12)))
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    routeBadge
                }

                trustBadge

                if !peer.handshakeReady {
                    Text("正在完成混合后量子握手…")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)
        }
        .buttonStyle(.plain)
    }

    private var routeBadge: some View {
        HStack(spacing: 4) {
            Image(systemName: peer.route == .lanDirect ? "wifi" : "arrow.triangle.2.circlepath")
            Text(peer.route == .lanDirect ? "局域网直连" : "密文中继")
        }
        .font(.caption2.weight(.medium))
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(
            (peer.route == .lanDirect ? Color.teal : Color.indigo).opacity(0.14),
            in: Capsule()
        )
        .foregroundStyle(peer.route == .lanDirect ? .teal : .indigo)
    }

    @ViewBuilder
    private var trustBadge: some View {
        switch peer.trustState {
        case .unverified:
            Label("未核验安全码 · 点此核验", systemImage: "exclamationmark.triangle.fill")
                .font(.caption2.weight(.medium))
                .foregroundStyle(.orange)
        case .verified:
            Label("已核验 · 已钉扎公钥", systemImage: "checkmark.seal.fill")
                .font(.caption2.weight(.medium))
                .foregroundStyle(.green)
        case .keyChanged:
            Label("公钥突变 · 已阻断通信", systemImage: "xmark.octagon.fill")
                .font(.caption2.weight(.bold))
                .foregroundStyle(.red)
        }
    }
}

private struct MessageBubbleView: View {
    let message: ChatMessage
    let senderLabel: String

    var body: some View {
        HStack {
            if message.isOutgoing { Spacer(minLength: 48) }

            VStack(alignment: message.isOutgoing ? .trailing : .leading, spacing: 4) {
                Text(senderLabel)
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                Text(message.text)
                    .font(.body)
                    .textSelection(.enabled)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(
                        message.isOutgoing ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.14),
                        in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                    )

                HStack(spacing: 6) {
                    Text(message.sentAt, style: .time)
                    if let expiresAt = message.expiresAt {
                        Label {
                            Text(expiresAt, style: .relative)
                        } icon: {
                            Image(systemName: "flame.fill")
                        }
                        .foregroundStyle(.orange)
                    }
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
            }

            if !message.isOutgoing { Spacer(minLength: 48) }
        }
    }
}

private struct SecurityLabPlaceholderSheet: View {
    @Bindable var viewModel: ChatRoomViewModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Image(systemName: "waveform.path.ecg.rectangle")
                    .font(.system(size: 42))
                    .foregroundStyle(.tint)
                Text("Security Lab 安全边界验证台")
                    .font(.title3.weight(.semibold))
                Text("完整交互式验证台（V2 中继窥探流、V3/V4 一键攻防触发、V5 前向保密自检、V6 沙箱零残留扫描与 V7 诚实边界卡片）将在 M5 里程碑接入。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 400)
            }
            .padding(28)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 500, minHeight: 340)
        #endif
    }
}
