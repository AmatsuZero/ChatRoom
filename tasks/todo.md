# Implementation Tasks: P2P Encrypted ChatRoom — V1

任务严格按模块依赖顺序（M0 → M5）排列，每个任务改动不超过 5 个文件，并附带明确验收条件与验证命令。

---

## M0: 仓库脚手架与编译期依赖锁死

- [x] Task M0.1: 初始化 Git 仓库、`.gitignore` 与顶层 `Package.swift`（锁定 6 个无头 Target 及依赖方向）
  - Acceptance: `Package.swift` 声明 `ChatCryptoCore`、`RelayWireContract`、`RelayServerLib`、`RelayServerCLI`、`ChatTransport`、`ChatRoomEngine`、`SecurityDrillCLI` 及其测试 Target；最低平台为 `.macOS(.v26)` / `.iOS(.v26)`；`RelayServerLib` 与 `ChatTransport` 不依赖 `ChatCryptoCore`，`ChatRoomEngine` 不依赖任何 UI 框架。
  - Verify: `swift package describe && swift build`
  - Files: `.gitignore`, `Package.swift`, 各 Target 占位 `Export.swift`（初始化骨架）

---

## M1-A: `crypto-protocol` (`ChatCryptoCore`)

- [x] Task M1A.1: 实现内存擦除工具、强类型错误与混合长期身份密钥（`Ed25519` + `MLDSA65` + `PeerID` 派生）
  - Acceptance: 可生成/序列化/反序列化 `IdentityKeyPair`；`PeerID` 按规范派生为 32 位十六进制指纹；`Zeroize.clear` 使用 `memset_s` 清零并释放缓冲区。
  - Verify: `swift build --target ChatCryptoCore`
  - Files: `Sources/ChatCryptoCore/Support/Zeroize.swift`, `Sources/ChatCryptoCore/Support/CryptoProtocolError.swift`, `Sources/ChatCryptoCore/Identity/IdentityKeyPair.swift`

- [x] Task M1A.2: 实现依赖注入存储协议与内存默认实现（`KeyStore`、`TrustStore`、`PeerTrustState`）
  - Acceptance: `InMemoryKeyStore` 支持按 `profile` 隔离读写删；`InMemoryTrustStore` 准确返回 `.unverified`、`.verified` 及公钥变化时的 `.keyChanged(expected, observed)`。
  - Verify: `swift build --target ChatCryptoCore`
  - Files: `Sources/ChatCryptoCore/Identity/KeyStore.swift`, `Sources/ChatCryptoCore/Identity/TrustStore.swift`

- [x] Task M1A.3: 实现混合后量子握手（`XWingMLKEM768X25519` + 双签规范 Transcript + 方向性 `RootKey`）与 60 位安全码
  - Acceptance: Initiator 与 Responder 完成握手后派生一致的双向链密钥；任意修改握手字段或破坏 Ed25519 / ML-DSA-65 任一签名均抛出 `.invalidSignature`；双方独立生成的 `SafetyNumber`（12 组 5 位数字）与 QR 载荷完全一致且与顺序无关。
  - Verify: `swift build --target ChatCryptoCore`
  - Files: `Sources/ChatCryptoCore/Handshake/HandshakeMessages.swift`, `Sources/ChatCryptoCore/Handshake/HandshakeSession.swift`, `Sources/ChatCryptoCore/Handshake/SafetyNumber.swift`

- [x] Task M1A.4: 实现定长随机填充（256/1024/4096 B）、逐条对称棘轮（含 64 步乱序防重放）与 `ChaChaPoly` 封包
  - Acceptance: <= 4094 B 明文严格对齐到 256 / 1024 / 4096 B 档位，超长返回 `.payloadTooLarge`；每条消息推进 `HKDF` 链并清零旧密钥；AAD 绑定协议版本、房间号、收发双方与序号；已消费序号重放抛出 `.replayedSequence`。
  - Verify: `swift build --target ChatCryptoCore`
  - Files: `Sources/ChatCryptoCore/Ratchet/Padding.swift`, `Sources/ChatCryptoCore/Ratchet/SymmetricRatchet.swift`, `Sources/ChatCryptoCore/Ratchet/EncryptedEnvelope.swift`

- [x] Task M1A.5: 编写 `ChatCryptoCoreTests` 完整单测与 V3/V4/V5 密码学验证用例
  - Acceptance: 覆盖正常握手与收发、MITM 安全码不一致与钉扎公钥突变阻断（V3）、密文/AAD 单比特翻转与历史重放拦截（V4）、导出第 5 条密钥无法解密第 1–4 条历史密文（V5）及三档密文长度断言。
  - Verify: `swift test --filter ChatCryptoCoreTests`
  - Files: `Tests/ChatCryptoCoreTests/HandshakeTests.swift`, `Tests/ChatCryptoCoreTests/SafetyNumberAndPinningTests.swift`, `Tests/ChatCryptoCoreTests/RatchetAndPaddingTests.swift`, `Tests/ChatCryptoCoreTests/AdversarialCryptoTests.swift`

---

## M1-B: `relay-server` (`RelayWireContract` + `RelayServerLib` + `RelayServerCLI`)

- [x] Task M1B.1: 定义平台无关 v1 信封契约（`RelayWireContract`）与内存房间注册表（`RoomRegistry`）
  - Acceptance: `RelayEnvelope` v1 JSON 编解码与 Spec 字段完全一致，包含 `.handshake` / `.chat` / `.control` / `.callSignal`；`RoomRegistry` 限制每房最多 8 人，第 9 人抛出 `.roomFull`，成员断开即清理。
  - Verify: `swift build --target RelayWireContract`
  - Files: `Sources/RelayWireContract/RelayEnvelope.swift`, `Sources/RelayServerLib/RoomRegistry.swift`, `Sources/RelayServerLib/SnoopAuditRecord.swift`

- [x] Task M1B.2: 实现原生 `Network.framework` WebSocket 零信任中继服务与可控恶意拦截器
  - Acceptance: `RelayServer` 支持指定端口或 `port=0` 启动与优雅关闭，拒绝 > 64 KB 帧与非法 JSON；`AdversarialInterceptor` 默认全关，支持 `snoopEnabled`、可注入 `MitmFrameRewriter`、`tamperNextChatFrame`、`replayLastChatFrame`；仅在 `enableSecurityLab == true` 且来自回环地址时受理 `admin_config`。
  - Verify: `swift build --target RelayServerLib`
  - Files: `Sources/RelayServerLib/AdversarialInterceptor.swift`, `Sources/RelayServerLib/RelayServer.swift`

- [x] Task M1B.3: 实现 `RelayServerCLI` 命令行入口与 `RelayServerTests` 集成测试
  - Acceptance: `swift run relay-server --host 127.0.0.1 --port 8765 [--snoop-log] [--enable-security-lab]` 可正常启动；测试覆盖 8 人满房/第 9 人拒入、定向转发隔离、断连清理、窥探日志、单比特翻转、重放以及非授权 `admin_config` 拒绝。
  - Verify: `swift test --filter RelayServerTests`
  - Files: `Sources/RelayServerCLI/main.swift`, `Tests/RelayServerTests/RelayRoomRoutingTests.swift`, `Tests/RelayServerTests/AdversarialRelayTests.swift`

---

## M2: `p2p-transport` (`ChatTransport`)

- [x] Task M2.1: 定义可插拔 `TransportAdapter` 抽象与 `RelayWebSocketTransport` 适配器
  - Acceptance: `TransportAdapter` 仅透传不透明 `Data` 与 `RelayFrameKind`；`RelayWebSocketTransport` 可连接本地 `RelayServer` 完成 `join`/`peer_list`/`relay_frame` 双向收发，断连时执行有界指数退避重连并在 `stop()` 时干净释放资源。
  - Verify: `swift build --target ChatTransport`
  - Files: `Sources/ChatTransport/TransportAdapter.swift`, `Sources/ChatTransport/TransportError.swift`, `Sources/ChatTransport/RelayWebSocketTransport.swift`

- [x] Task M2.2: 实现局域网直连适配器（`LanDirectTransport`）与混合路由器（`HybridTransportRouter`）
  - Acceptance: `LanDirectTransport` 使用 `_p2pchat._tcp` 与 `roomHash` 脱敏 TXT Record 及 `UInt32` 大端长度前缀分帧（拒绝 > 64 KB 帧）；`HybridTransportRouter` 优先走局域网直连，直连失败自动回退中继并发出 `.routeChanged`。
  - Verify: `swift build --target ChatTransport`
  - Files: `Sources/ChatTransport/LanDirectTransport.swift`, `Sources/ChatTransport/HybridTransportRouter.swift`

- [x] Task M2.3: 编写 `ChatTransportTests` 单元测试与本地环回集成测试
  - Acceptance: 验证 Mock 路由直连优先与故障切换、真实 `RelayServer` WebSocket 双向透传、以及长度前缀分帧器的粘包/半包/超长帧断开行为。
  - Verify: `swift test --filter ChatTransportTests`
  - Files: `Tests/ChatTransportTests/RelayTransportTests.swift`, `Tests/ChatTransportTests/LanDirectTransportTests.swift`, `Tests/ChatTransportTests/HybridRouterTests.swift`

---

## M3: `chat-engine` (`ChatRoomEngine` + `SecurityDrillCLI`)

- [x] Task M3.1: 实现引擎数据模型、纯内存消息存储（含阅后即焚）与两两会话协调器
  - Acceptance: `EphemeralMessageStore` 仅驻留内存，支持按过期时间清理与显式擦除；`PairwiseSessionCoordinator` 按 `localPeerId < remotePeerId` 确定性分配 Initiator/Responder，并在 `.keyChanged` 时拒绝加解密。
  - Verify: `swift build --target ChatRoomEngine`
  - Files: `Sources/ChatRoomEngine/ChatRoomConfig.swift`, `Sources/ChatRoomEngine/ChatEngineModels.swift`, `Sources/ChatRoomEngine/EphemeralMessageStore.swift`, `Sources/ChatRoomEngine/PairwiseSessionCoordinator.swift`

- [x] Task M3.2: 实现无头主引擎 `ChatRoomEngine` actor
  - Acceptance: 完整暴露 `joinRoom`、`leaveRoom`、`sendMessage`、`verifyPeer`、`acceptChangedKeyAndReverify`、`destroySession`、`snapshot` 与 `events` 流；无任何 UI 框架依赖；退出成员会话即时清零，新成员收不到历史消息。
  - Verify: `swift build --target ChatRoomEngine`
  - Files: `Sources/ChatRoomEngine/ChatRoomEngine.swift`

- [x] Task M3.3: 编写 `ChatRoomEngineTests` 与端到端 V1–V5 自动化安全边界验证套件
  - Acceptance: 在真实本地 `RelayServer` 上自动化通过 V1（链路无明文 + 定长档位）、V2（中继窥探仅见密文与元数据）、V3（未核验 MITM 安全码不同 + 钉扎后 `.keyChangedBlocked` 强阻断）、V4（单比特篡改与重放拦截）、V5（3 人房迟到/退出历史隔离与前向保密）。
  - Verify: `swift test --filter ChatRoomEngineTests`
  - Files: `Tests/ChatRoomEngineTests/RoomLifecycleTests.swift`, `Tests/ChatRoomEngineTests/KeyChangeBlockingTests.swift`, `Tests/ChatRoomEngineTests/SecurityBoundaryVerificationTests.swift`

- [x] Task M3.4: 实现可执行重放演练工具 `SecurityDrillCLI`（`security-drill`）
  - Acceptance: 支持 `--scenario all|snoop|mitm|tamper|replay|forward-secrecy|membership` 与可选 `--json` 输出；每组场景用真实本地 `RelayServer`（临时端口）与 `ChatRoomEngine` 跑通并打印清晰可读的攻防过程与结果，连续重复执行无端口冲突。
  - Verify: `swift run security-drill --scenario all && swift run security-drill --scenario replay`
  - Files: `Sources/SecurityDrillCLI/DrillScenarios.swift`, `Sources/SecurityDrillCLI/main.swift`

---

## M4: `native-app` 核心（`ChatRoomApp` — macOS 26+ & iOS 26+）

- [x] Task M4.1: 配置 `App/project.yml` 并使用 `xcodegen` 生成双端 `ChatRoomApp.xcodeproj`
  - Acceptance: 项目包含 `ChatRoomApp-macOS`（macOS 26.0+）、`ChatRoomApp-iOS`（iOS 26.0+）及 `ChatRoomAppTests` 目标，正确链接本地 Swift Package `ChatRoomEngine`（并仅通过公开接口调用）。
  - Verify: `xcodegen generate --spec App/project.yml && xcodebuild -project App/ChatRoomApp.xcodeproj -list`
  - Files: `App/project.yml`, `App/Shared/ChatRoomApp.swift`, `App/Shared/Support/AppEntitlements.plist`

- [x] Task M4.2: 实现 Apple Keychain 安全存储适配器（按 `--profile` 隔离）与 `ChatRoomViewModel`
  - Acceptance: `KeychainKeyStore` 与 `KeychainTrustStore` 使用 `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` 且按 `profile` 命名空间隔离；`ChatRoomViewModel`（`@MainActor @Observable`）完整消费 `ChatRoomEngine.events`，不含任何密码学底层逻辑或明文日志。
  - Verify: `xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' build`
  - Files: `App/Shared/Storage/KeychainKeyStore.swift`, `App/Shared/Storage/KeychainTrustStore.swift`, `App/Shared/ViewModels/ChatRoomViewModel.swift`

- [x] Task M4.3: 实现建房/入房页、加密聊天室主界面与终端防窥遮罩
  - Acceptance: 支持无账号免登录加入房间、展示每成员链路徽章（`局域网直连` / `密文中继`）和明确三态信任徽章（黄-未核验 / 绿-已核验 / 红-公钥突变阻断）、关闭输入框自动纠错、提供「一键销毁会话」和阅后即焚定时开关、切后台或窗口失焦自动覆盖 `PrivacyBlurOverlay`。
  - Verify: `xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' build`
  - Files: `App/Shared/Views/JoinRoomView.swift`, `App/Shared/Views/ChatRoomView.swift`, `App/Shared/Views/PrivacyBlurOverlay.swift`

- [x] Task M4.4: 实现安全码核验二维码弹窗与公钥突变红色阻断视图
  - Acceptance: `SafetyNumberSheet` 展示 12 组 60 位安全码、CoreImage 二维码及「确认核验并钉扎公钥」按钮；`KeyChangeAlertView` 在 `.keyChangedBlocked` 时展示原指纹与新指纹并要求显式核对后才解除阻断；同时通过 iOS Simulator 构建。
  - Verify: `xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-iOS -destination 'platform=iOS Simulator,name=iPhone 18 Pro' build`
  - Files: `App/Shared/Support/QRCodeGenerator.swift`, `App/Shared/Views/SafetyNumberSheet.swift`, `App/Shared/Views/KeyChangeAlertView.swift`

---

## M5: Security Lab 可视化验证台、V6/V7 验收与交付文档

- [ ] Task M5.1: 实现交互式 `SecurityLabView`（集成 V2–V7 全部演示与自检）
  - Acceptance: 连接本地 `--enable-security-lab` 中继时可实时查看服务端窥探日志（V2）、一键触发 MITM / 1-bit 篡改 / 重放（V3/V4）；内置「前向保密自检（V5，输出 `0/4`）」、「扫描本机沙箱残留（V6，输出 `0` 处明文残留）」按钮与诚实三层安全边界卡片（V7）。
  - Verify: `xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' build && xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-iOS -destination 'platform=iOS Simulator,name=iPhone 18 Pro' build`
  - Files: `App/Shared/Views/SecurityLabView.swift`, `App/Shared/ViewModels/SecurityLabViewModel.swift`, `App/Shared/Views/ChatRoomView.swift`

- [ ] Task M5.2: 编写原生端存储隔离与 V6 终端零落盘自动化测试
  - Acceptance: `KeychainAdapterTests` 验证 `alice`/`bob` 双 profile 完全隔离；`EndpointZeroPersistenceTests` 在完成带特征词对话并执行 `destroySession()` 后扫描沙箱临时目录、Documents、Caches 与 `UserDefaults`，断言特征词残留为 `0`。
  - Verify: `xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' test`
  - Files: `App/Tests/KeychainAdapterTests.swift`, `App/Tests/EndpointZeroPersistenceTests.swift`

- [ ] Task M5.3: 编写根目录 `README.md` 并执行 V1 全量验收门禁（C5）
  - Acceptance: `README.md` 说明模块架构、构建与启动命令、macOS 双开联调步骤以及 V1–V7 可复现验证指南；全量测试与演练脚本 100% 通过且无编译警告。
  - Verify: `swift test && swift run security-drill --scenario all && xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' test && xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-iOS -destination 'platform=iOS Simulator,name=iPhone 18 Pro' build`
  - Files: `README.md`
