import SwiftUI

public struct JoinRoomView: View {
    @Bindable var viewModel: ChatRoomViewModel

    public init(viewModel: ChatRoomViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    headerSection
                    formCard
                    boundaryReminderCard
                }
                .padding(24)
                .frame(maxWidth: 580)
                .frame(maxWidth: .infinity)
            }
            .navigationTitle("ChatRoom")
        }
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 14) {
                Image("BrandIcon")
                    .resizable()
                    .interpolation(.high)
                    .scaledToFit()
                    .frame(width: 52, height: 52)
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .shadow(color: .black.opacity(0.18), radius: 6, y: 2)
                VStack(alignment: .leading, spacing: 2) {
                    Text("混合后量子 P2P 加密聊天室")
                        .font(.title2.weight(.semibold))
                    Text("身份配置：\(viewModel.profile) · 无需注册登录 · 纯内存零落盘")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Text("使用 X-Wing（ML-KEM-768 + X25519）与 Ed25519 + ML-DSA-65 双签握手，逐条消息棘轮加密并定长填充。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
    }

    private var formCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                Text("房间号 / 共享口令")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                TextField("例如：project-zero-trust", text: $viewModel.roomIdInput)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled(true)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("房间内显示昵称（通过端到端密文同步，中继不可见）")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                TextField("例如：Alice", text: $viewModel.displayNameInput)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled(true)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("零信任中继地址（WebSocket，留空则仅局域网直连）")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                TextField("ws://127.0.0.1:8765", text: $viewModel.relayURLInput)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled(true)
            }

            Toggle(isOn: $viewModel.enableLanDirect) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("启用局域网直连优先（Bonjour _p2pchat._tcp）")
                        .font(.subheadline)
                    Text("同网段自动优先直连，中继仅在跨网段或直连失败时回退转发密文。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Picker("阅后即焚定时", selection: $viewModel.ttlPreset) {
                ForEach(EphemeralTTLPreset.allCases) { preset in
                    Text(preset.rawValue).tag(preset)
                }
            }
            .pickerStyle(.segmented)

            if let errorMessage = viewModel.errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(errorMessage)
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            Button {
                Task { await viewModel.joinRoom() }
            } label: {
                HStack {
                    if viewModel.isConnecting {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "arrow.right.circle.fill")
                    }
                    Text(viewModel.isConnecting ? "正在连接并建立后量子握手…" : "加入加密聊天室")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
            }
            .buttonStyle(.borderedProminent)
            .disabled(viewModel.isConnecting)
        }
        .padding(20)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    private var boundaryReminderCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("诚实安全边界提示", systemImage: "info.circle.fill")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.orange)
            Text("本应用绝不宣称“绝对安全”：首次连接成员在完成带外 60 位安全码核验前将标记为黄色“未核验”；端到端加密无法阻止已被植入木马的终端、对方拍屏录屏或中继连接元数据观测。")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}
