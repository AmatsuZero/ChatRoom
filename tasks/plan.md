# Implementation Plan: P2P Encrypted ChatRoom — V1

本计划基于已确认的 [能力图谱](../spec/capability-map.md) 与 5 份模块 Spec，规划从零搭建组件化无头加密核心、零信任中继、可插拔传输层、可执行攻防演练工具，以及 macOS + iOS 双端原生客户端的完整路径与验收里程碑。

## 1. 组件依赖与并行策略

```mermaid
flowchart LR
    M0["M0: 仓库脚手架与编译期依赖锁死"]
    M1A["M1-A: crypto-protocol<br/>(ChatCryptoCore)"]
    M1B["M1-B: relay-server<br/>(RelayWireContract + RelayServerLib + CLI)"]
    M2["M2: p2p-transport<br/>(ChatTransport)"]
    M3["M3: chat-engine + security-drill<br/>(ChatRoomEngine + SecurityDrillCLI)"]
    M4["M4: native-app 核心<br/>(ChatRoomApp macOS/iOS)"]
    M5["M5: Security Lab 与 V1 总验收"]

    M0 --> M1A
    M0 --> M1B
    M1B --> M2
    M1A --> M3
    M2 --> M3
    M3 --> M4
    M4 --> M5
```

- **可并行轨道**：
  - `M1-A (crypto-protocol)` 与 `M1-B (relay-server)` 彼此零依赖，可完全并行开发与测试。
  - `M2 (p2p-transport)` 仅依赖 `RelayWireContract`，在 `M1-B` 的线级信封契约就绪后即可提前启动，无需等待 `M1-A` 全部收尾。
- **必须串行路径**：
  - `M3 (chat-engine)` 必须等待 `M1-A` 与 `M2` 均通过各自的 Checkpoint 后，再组合两两会话状态机并运行 V1–V5 集成验证。
  - `M4 (native-app)` 与 `M5 (Security Lab)` 严格消费 `ChatRoomEngine` 公开契约，在 `M3` 验收通过后推进，避免 UI 层返工。

## 2. V1 里程碑规划（M0 – M5）

### M0：仓库初始化与编译期安全边界锁定
- **目标**：初始化 Git 仓库、`.gitignore` 与顶层 `Package.swift`，把模块边界直接写入编译器依赖图。
- **关键产出**：`Package.swift`（Swift 6.4+，`StrictConcurrency` 全量开启，最低部署目标 `macOS 26` / `iOS 26`），确保 `RelayServerLib` 与 `ChatTransport` 无法引用 `ChatCryptoCore`，`ChatRoomEngine` 无法引用任何 UI 框架。
- **Checkpoint C0**：`swift build` 在空壳目标上零错误、零警告通过。

### M1：双底座并行交付（`crypto-protocol` ∥ `relay-server`）
- **Track A — `ChatCryptoCore`**：
  1. `Zeroize`（基于 `memset_s`）+ `IdentityKeyPair`（`Curve25519.Signing` + `MLDSA65`、`PeerID` 派生）+ `KeyStore` / `TrustStore` 协议与内存实现。
  2. `HandshakeMessages` + `HandshakeSession`（`XWingMLKEM768X25519` 封装/解封装、规范化 Transcript 双签认证、字典序方向根密钥派生）+ `SafetyNumber`（60 位 12 组安全码与 QR 载荷）。
  3. `Padding`（256 B / 1024 B / 4096 B 三档随机填充）+ `SymmetricRatchet`（逐条 `HKDF` 推进、64 步乱序窗口、防重放拒绝）+ `EncryptedEnvelope`（`ChaChaPoly` + 严格 AAD 绑定）。
  4. `ChatCryptoCoreTests`：覆盖 V3 密码层、V4 篡改/重放、V5 历史消息前向保密。
- **Track B — `RelayWireContract` + `RelayServerLib` + `RelayServerCLI`**：
  1. `RelayWireContract`（平台无关 v1 `RelayEnvelope`、`RelayFrameKind` 含预留 `.callSignal`）。
  2. `RoomRegistry`（纯内存、单房上限 8 人、断连自动清理）+ `RelayServer`（原生 `NWListener` + `NWProtocolWebSocket`，支持 `port=0` 临时端口）。
  3. `AdversarialInterceptor`（`snoopEnabled`、`mitmKeySubstitutionEnabled` 外部钩子、`tamperNextChatFrame`、`replayLastChatFrame`，强制校验 `--enable-security-lab` 且仅限回环来源）+ `RelayServerCLI`。
  4. `RelayServerTests`：并发 8 人建房/第 9 人 `room_full`、定向转发、恶意开关与权限护栏测试。
- **Checkpoint C1**：`swift test --filter "ChatCryptoCoreTests|RelayServerTests"` 全部通过。

### M2：可插拔 P2P 与中继传输层（`p2p-transport`）
- **目标**：实现零密码依赖的 `ChatTransport`，提供局域网直连优先、中继自动回退的混合路由。
- **关键产出**：
  1. `TransportAdapter`、`TransportFrame`、`TransportEvent` 与 `TransportError`。
  2. `RelayWebSocketTransport`（对接真实 `RelayServer`，带指数退避重连）。
  3. `LanDirectTransport`（Bonjour `_p2pchat._tcp`、`roomHash` 脱敏 TXT Record、`UInt32` 大端长度前缀防粘包/半包，拒绝 > 64 KB 帧）。
  4. `HybridTransportRouter`（直连命中优先、直连失败自动切回中继并发出 `.routeChanged`）。
- **Checkpoint C2**：`swift test --filter ChatTransportTests` 全部通过。

### M3：无头聊天引擎与可执行重放演练工具（`chat-engine` + `security-drill`）
- **目标**：打通全链路端到端混合后量子房间通信，并交付可自动化测试 + 可命令行随时重放的 V1–V5 攻防演练套件。
- **关键产出**：
  1. `PairwiseSessionCoordinator`（`localPeerId < remotePeerId` 确定性角色仲裁、两两握手与棘轮路由）+ `EphemeralMessageStore`（纯内存消息流、阅后即焚清理、一键清零）。
  2. `ChatRoomEngine` 主入口 actor（`joinRoom` / `leaveRoom` / `sendMessage` / `verifyPeer` / `acceptChangedKeyAndReverify` / `destroySession` / `events`），严格执行 `.keyChanged` 发送阻断。
  3. `SecurityBoundaryVerificationTests`（真实进程内 `RelayServer` + 2–3 个引擎，跑通 V1–V5 全部断言）。
  4. `SecurityDrillCLI`（`swift run security-drill --scenario all|snoop|mitm|tamper|replay|forward-secrecy|membership [--json]`）。
- **Checkpoint C3**：`swift test` 全无头测试通过，且连续两次执行 `swift run security-drill --scenario all` 均返回退出码 `0` 无端口冲突。

### M4：V1 双端原生客户端核心（`native-app` — macOS 26+ & iOS 26+）
- **目标**：使用本机已安装的 `xcodegen` 生成可维护的 `App/ChatRoomApp.xcodeproj`，交付 macOS + iOS 共享 SwiftUI 聊天体验与系统级 Keychain / 隐私防护。
- **关键产出**：
  1. `App/project.yml` + `App/ChatRoomApp.xcodeproj`（含 `ChatRoomApp-macOS` 与 `ChatRoomApp-iOS` 双 scheme，引用本地 Swift Package `ChatRoomEngine`）。
  2. `KeychainKeyStore` & `KeychainTrustStore`（`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`，支持 `--profile` 多开隔离）+ `ChatRoomViewModel`（`@MainActor @Observable`）。
  3. 核心界面：`JoinRoomView`、`ChatRoomView`（黄/绿/红三态信任徽章 + `LAN Direct` / `Relay` 链路徽章 + 禁用输入法自动纠错 + 一键销毁与阅后即焚）、`SafetyNumberSheet`（60 位 12 组安全码 + CoreImage 二维码）、`KeyChangeAlertView`（公钥突变红色阻断弹窗）、`PrivacyBlurOverlay`（后台/失焦模糊防截屏）。
- **Checkpoint C4**：`xcodebuild` 同时通过 macOS 与 iOS 27.3 模拟器（`iPhone 18 Pro` / `iPhone 17`）构建；本机 macOS 双开 `--profile alice` / `--profile bob` 完成无账号建连聊天与安全码核验。

### M5：Security Lab 可视化验证台、V6/V7 验收与项目收尾
- **目标**：在 App 内交付完整的交互式攻防演练台，跑通 V6 零落盘自动化检查与 V7 硬边界验证手册。
- **关键产出**：
  1. `SecurityLabView`：服务器实时窥探视图（V2）、一键触发 MITM / 1-bit 篡改 / 重放（V3/V4）、一键「前向保密内存自检（V5，输出 `0/4`）」、一键「扫描本机沙箱残留（V6，输出 `0` 处残留）」、诚实三层安全边界卡片（V7）。
  2. `KeychainAdapterTests` + `EndpointZeroPersistenceTests`（V6 自动化沙箱全扫描）。
  3. 根目录 `README.md`（架构图、一键运行 `relay-server` / `security-drill` / macOS 双开演示命令、以及 V1–V7 完整验证操作指南）。
- **Checkpoint C5（V1 交付门禁）**：`swift test`、`swift run security-drill --scenario all`、macOS `xcodebuild test`、iOS Simulator `xcodebuild build` 全部通过。

## 3. 主要技术风险与缓解策略

| 风险项 | 影响 | 缓解策略 |
| --- | --- | --- |
| **`MLDSA65` 公钥与签名尺寸较大** | `MLDSA65` 公钥约 1952 B、签名约 3309 B，`XWing` 公钥 1216 B；JSON + Base64 封装后单条握手包约 8–10 KB，若帧上限设得过小会触发截断 | 将 `RelayServer` 与 `LanDirectTransport` 单帧上限设为 `64 KB`，并在 `HandshakeTests` 中显式断言序列化字节大小与边界校验 |
| **MITM 演示不能破坏 `RelayServerLib` 零加密依赖约束** | 如果中继直接引用 `ChatCryptoCore` 构造伪造握手，会违背“服务端零加密依赖”的架构不变量 | 在 `RelayServerLib` 仅暴露抽象闭包钩子 `MitmFrameRewriter: (@Sendable (RelayEnvelope) -> RelayEnvelope)?`；真实 MITM 重写逻辑由测试套件、`SecurityDrillCLI` 或独立的本地演示代理注入 |
| **unsigned macOS 测试宿主访问 Keychain 权限** | 无开发者签名运行 `xcodebuild test` 时，部分 Keychain 查询可能遇到 `-34018`（missing entitlement） | 在 `project.yml` 为测试目标配置正确的本地开发签名/Ad-hoc entitlements，并让 `KeychainKeyStore` 同时支持显式 service 隔离与清晰错误码；如无签名环境限制则记录并在 App 目标实机验证 |
| **Bonjour 局域网权限弹窗影响 CI/自动化测试** | macOS/iOS 局域网广播可能弹出系统授权框导致无头测试卡住 | `LanDirectTransport` 的单元测试拆分为“纯分帧器单测 + `127.0.0.1` 显式端口直连测试”，不依赖多播广播；真实 Bonjour 发现留在本地 App 联调检查 |
| **Swift 6 并发与双端同时握手竞态** | 两人同时加入房间时若同时发起 `HandshakeInit`，容易造成会话覆盖或序号错位 | 由 `PairwiseSessionCoordinator` 严格按 `localPeerId < remotePeerId` 字典序分配 Initiator/Responder，所有状态收敛在单个 `ChatRoomEngine` actor 内 |

## 4. 阶段验收门禁汇总

| Checkpoint | 触发时机 | 必须通过的命令 / 验证 |
| --- | --- | --- |
| **C0** | M0 完成 | `swift build` 零错误 + 检查 `Package.swift` 依赖拓扑无违规 |
| **C1** | M1 完成 | `swift test --filter "ChatCryptoCoreTests|RelayServerTests"` 全通过 |
| **C2** | M2 完成 | `swift test --filter ChatTransportTests` 全通过 |
| **C3** | M3 完成 | `swift test` 全通过 + `swift run security-drill --scenario all` 连续 2 次退出码 `0` |
| **C4** | M4 完成 | macOS 与 iOS Simulator（`iPhone 18 Pro`）`xcodebuild build` 均成功 |
| **C5** | M5 完成 | 全量 `swift test` + `security-drill` + macOS `xcodebuild test`（含 V6 零落盘）+ iOS `xcodebuild build` 均通过 |
