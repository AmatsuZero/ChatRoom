import SwiftUI

public struct KeyChangeAlertView: View {
    let peerId: String
    let expectedFingerprint: String
    let observedFingerprint: String
    let safetyNumber: String?
    let onKeepBlocked: () -> Void
    let onAcceptAndReverify: () -> Void

    public init(
        peerId: String,
        expectedFingerprint: String,
        observedFingerprint: String,
        safetyNumber: String?,
        onKeepBlocked: @escaping () -> Void,
        onAcceptAndReverify: @escaping () -> Void
    ) {
        self.peerId = peerId
        self.expectedFingerprint = expectedFingerprint
        self.observedFingerprint = observedFingerprint
        self.safetyNumber = safetyNumber
        self.onKeepBlocked = onKeepBlocked
        self.onAcceptAndReverify = onAcceptAndReverify
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 12) {
                        Image(systemName: "exclamationmark.octagon.fill")
                            .font(.system(size: 36))
                            .foregroundStyle(.red)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("已强制阻断通信：对方公钥发生突变")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.red)
                            Text("成员 \(peerId.prefix(16))… 的长期身份指纹与本机 Keychain 钉扎记录不一致。")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }

                    VStack(alignment: .leading, spacing: 12) {
                        fingerprintRow(label: "原已钉扎公钥指纹（可信）", value: expectedFingerprint, tint: .green)
                        Divider()
                        fingerprintRow(label: "本次收到的新公钥指纹（可疑）", value: observedFingerprint, tint: .red)
                    }
                    .padding(14)
                    .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 12))

                    if let safetyNumber {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("新观察密钥对应的 60 位安全码")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Text(safetyNumber)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.06), in: RoundedRectangle(cornerRadius: 10))
                    }

                    Text("常见原因：\n1. 恶意中继或网络中间人正在发动 MITM 密钥替换攻击（高危）；\n2. 对方更换了新设备或清除了本机 Keychain。\n\n在您通过其他可信渠道确认新安全码无误前，系统绝不向该成员加密发送任何消息。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                    HStack(spacing: 12) {
                        Button("保持阻断（安全默认）", role: .cancel) {
                            onKeepBlocked()
                        }
                        .buttonStyle(.borderedProminent)

                        Spacer()

                        Button("已带外核实新安全码，重新钉扎并建连", role: .destructive) {
                            onAcceptAndReverify()
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(24)
            }
            .navigationTitle("安全阻断警报（V3）")
        }
        #if os(macOS)
        .frame(minWidth: 520, minHeight: 460)
        #endif
    }

    private func fingerprintRow(label: String, value: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint)
            Text(value)
                .font(.caption.monospaced())
                .textSelection(.enabled)
        }
    }
}
