import ChatCryptoCore
import ChatRoomEngine
import SwiftUI

public struct SafetyNumberSheet: View {
    let peer: PeerSessionSummary
    let localFingerprint: String
    let onVerify: () -> Void
    @Environment(\.dismiss) private var dismiss

    public init(
        peer: PeerSessionSummary,
        localFingerprint: String,
        onVerify: @escaping () -> Void
    ) {
        self.peer = peer
        self.localFingerprint = localFingerprint
        self.onVerify = onVerify
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    statusHeader

                    if let qrPayload = peer.safetyNumberQRPayload,
                       let cgImage = QRCodeGenerator.makeCGImage(from: qrPayload, scale: 8) {
                        Image(cgImage, scale: 1.0, label: Text("安全码二维码"))
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 180, height: 180)
                            .padding(12)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        Text("60 位混合身份安全码（12 组）")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)

                        if let safetyNumber = peer.safetyNumber {
                            safetyNumberGrid(safetyNumber)
                        } else {
                            Text("握手尚未完成，暂未生成安全码。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 12))

                    Text("请通过面对面、电话或其他可信通道与对方逐组比对上述 12 组数字。只有当双方看到的数字完全一致时，才能排除中继或网络中间人公钥替换（MITM）。")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    if case .verified = peer.trustState {
                        Label("已钉扎该成员公钥指纹（仅存本机 Keychain，不同步 iCloud）", systemImage: "checkmark.seal.fill")
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.green)
                    } else if peer.handshakeReady {
                        Button {
                            onVerify()
                            dismiss()
                        } label: {
                            Label("确认数字完全一致并钉扎公钥", systemImage: "checkmark.shield.fill")
                                .fontWeight(.semibold)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 6)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                    }
                }
                .padding(24)
            }
            .navigationTitle("核验安全码 · \(peer.displayName ?? String(peer.peerId.prefix(10)))")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 540)
        #endif
    }

    private var statusHeader: some View {
        HStack(spacing: 12) {
            Image(systemName: iconName)
                .font(.title2)
                .foregroundStyle(iconColor)
            VStack(alignment: .leading, spacing: 2) {
                Text(statusTitle)
                    .font(.headline)
                Text("对方 PeerID: \(peer.peerId)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
    }

    private func safetyNumberGrid(_ grouped: String) -> some View {
        let chunks = grouped.split(separator: " ").map(String.init)
        let columns = Array(repeating: GridItem(.flexible(), spacing: 10), count: 4)
        return LazyVGrid(columns: columns, spacing: 10) {
            ForEach(Array(chunks.enumerated()), id: \.offset) { _, group in
                Text(group)
                    .font(.system(.body, design: .monospaced).weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .background(.background, in: RoundedRectangle(cornerRadius: 6))
            }
        }
    }

    private var iconName: String {
        switch peer.trustState {
        case .verified: return "checkmark.shield.fill"
        case .unverified: return "exclamationmark.shield.fill"
        case .keyChanged: return "xmark.shield.fill"
        }
    }

    private var iconColor: Color {
        switch peer.trustState {
        case .verified: return .green
        case .unverified: return .orange
        case .keyChanged: return .red
        }
    }

    private var statusTitle: String {
        switch peer.trustState {
        case .verified: return "已核验 · 端到端混合后量子加密"
        case .unverified: return "未核验 · 请带外比对安全码"
        case .keyChanged: return "高危警告 · 对方身份公钥已突变"
        }
    }
}
