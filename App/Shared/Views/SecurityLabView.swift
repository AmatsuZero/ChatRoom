import ChatCryptoCore
import RelayWireContract
import SwiftUI

public struct SecurityLabView: View {
    @Bindable var chatViewModel: ChatRoomViewModel
    @State private var labViewModel = SecurityLabViewModel()
    @Environment(\.dismiss) private var dismiss

    public init(viewModel: ChatRoomViewModel) {
        self.chatViewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if let feedback = labViewModel.lastActionMessage {
                        HStack(spacing: 8) {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(.blue)
                            Text(feedback)
                                .font(.footnote)
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.blue.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    }

                    adversarialControlsSection
                    snoopAuditSection
                    selfChecksSection
                    honestBoundaryCard
                }
                .padding(20)
            }
            .navigationTitle("Security Lab · 可验证安全边界台")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 660, minHeight: 620)
        #endif
    }

    // MARK: - V3/V4 Loopback Relay Controls

    private var adversarialControlsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("恶意中继攻防控制（V2 / V3 / V4）", systemImage: "bolt.shield.fill")
                .font(.headline)

            if !chatViewModel.isLocalSecurityLabRelay {
                Text("当前未连接到本地回环中继（127.0.0.1 / localhost），远程中继已强制禁用管理演练指令以防滥用。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text("需先以 `swift run relay-server --host 127.0.0.1 --port 8765 --enable-security-lab` 启动本地演练中继。")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Toggle("开启恶意服务器窥探日志（V2：推送中继视角原始报文）", isOn: $labViewModel.snoopEnabled)
                    .onChange(of: labViewModel.snoopEnabled) { _, _ in
                        Task { await labViewModel.applySwitches(using: chatViewModel) }
                    }

                Toggle("开启握手公钥替换 MITM 开关（V3：需重新握手生效）", isOn: $labViewModel.mitmEnabled)
                    .onChange(of: labViewModel.mitmEnabled) { _, _ in
                        Task { await labViewModel.applySwitches(using: chatViewModel) }
                    }

                HStack(spacing: 10) {
                    Button {
                        Task { await labViewModel.triggerTamperNextFrame(using: chatViewModel) }
                    } label: {
                        Label("翻转下一条密文 1 bit（V4）", systemImage: "waveform.badge.exclamationmark")
                    }
                    .buttonStyle(.bordered)

                    Button {
                        Task { await labViewModel.triggerReplayLastFrame(using: chatViewModel) }
                    } label: {
                        Label("重放上一条密文（V4）", systemImage: "arrow.counterclockwise.circle")
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
    }

    // MARK: - V2 Live Snoop Feed

    private var snoopAuditSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("中继服务器实时窥探视角（V2）", systemImage: "eye.trianglebadge.exclamationmark")
                    .font(.headline)
                Spacer()
                Text("已捕获 \(chatViewModel.snoopRecords.count) 条")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Text("可见元数据：roomId、fromPeerId → toPeerId、帧类型、对齐后密文字节数。不可见：任何聊天正文、昵称明文与会话密钥。")
                .font(.caption)
                .foregroundStyle(.secondary)

            if chatViewModel.snoopRecords.isEmpty {
                Text("开启上方“窥探日志”开关并收发消息后，此处实时展示中继服务截获的原始密文信封。")
                    .font(.footnote)
                    .foregroundStyle(.tertiary)
                    .padding(.vertical, 8)
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(Array(chatViewModel.snoopRecords.prefix(8).enumerated()), id: \.offset) { _, rec in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text("[\(rec.frameKind.rawValue)] \(rec.fromPeerId.prefix(8))… → \(rec.toPeerId?.prefix(8) ?? "broadcast")…")
                                    .font(.caption.monospaced().weight(.semibold))
                                Spacer()
                                Text("\(rec.payloadByteCount) B")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Text("Base64: \(rec.payloadPreviewBase64)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        .padding(8)
                        .background(.background, in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
    }

    // MARK: - V5 & V6 Built-in Local Self-Checks

    private var selfChecksSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("内置自动化自检（V5 前向保密 · V6 沙箱零落盘）", systemImage: "checkmark.seal.text.page.fill")
                .font(.headline)

            // V5 Forward Secrecy
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("V5 · 逐条 HKDF 棘轮前向保密自检")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Button("立即执行 V5 自检") {
                        labViewModel.runForwardSecrecyAudit()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                if let fs = labViewModel.forwardSecrecyReport {
                    HStack(spacing: 8) {
                        Image(systemName: fs.passed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                            .foregroundStyle(fs.passed ? .green : .red)
                        Text("历史密文破解数：\(fs.decryptedWithLaterKeyCount)/\(fs.totalHistoricalMessages) · 密文对齐长度：\(fs.ciphertextLengths.map(String.init).joined(separator: ", ")) B")
                            .font(.caption.monospaced())
                    }
                }
            }

            Divider()

            // V6 Zero-Persistence Scan
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("V6 · 本机沙箱与 UserDefaults 明文残留扫描")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Button("扫描本机沙箱残留") {
                        labViewModel.runSandboxZeroPersistenceScan(using: chatViewModel)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.teal)
                    .controlSize(.small)
                }

                TextField("待检特征词（例如对话中发过的标记词）", text: $labViewModel.probeMarkerInput)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled(true)

                if let scan = labViewModel.sandboxScanReport {
                    HStack(spacing: 8) {
                        Image(systemName: scan.passed ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(scan.passed ? .green : .red)
                        Text("已扫 \(scan.scannedFileCount) 个沙箱文件 + \(scan.scannedUserDefaultsKeys) 项偏好设置 → 命中残留：\(scan.markerFoundCount) 处")
                            .font(.caption.monospaced())
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
    }

    // MARK: - V7 Honest Three-Layer Security Boundary Card

    private var honestBoundaryCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("诚实三层安全边界说明（V7 · 绝不宣称“绝对安全”）", systemImage: "scale.3d")
                .font(.headline)

            boundaryRow(
                tier: "协议层强保证",
                color: .green,
                detail: "X-Wing（ML-KEM-768 + X25519）混合后量子握手 + Ed25519/ML-DSA-65 双签；核验安全码并钉扎后可防主动 MITM；ChaCha20-Poly1305 AEAD 防篡改；单调序号窗口防重放；逐条 HKDF 棘轮实现前向保密。"
            )

            boundaryRow(
                tier: "工程层尽力缓解",
                color: .orange,
                detail: "256/1024/4096 B 定长填充隐藏精确字数；消息纯内存驻留且支持阅后即焚与一键销毁；密钥存本机 Keychain（不同步 iCloud）；禁自动纠错与后台自动模糊遮罩；同网段优先局域网直连。"
            )

            boundaryRow(
                tier: "明确防不住的边界",
                color: .red,
                detail: "1) 已被植入木马/录屏软件的受控终端或本机内存调试器（lldb）；2) 聊天对方的物理拍屏/截图转述；3) 中继服务器仍可见房间号、PeerID、连接时间与流量频次元数据；4) 用户跳过带外安全码核验时的首次主动 MITM。"
            )
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 12))
    }

    private func boundaryRow(tier: String, color: Color, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(tier)
                .font(.caption.weight(.bold))
                .foregroundStyle(color)
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }
}
