# Spec: Headless Chat Room SDK (`chat-engine`) — V1

- **Capability Map ID**: `chat-engine` (see `spec/capability-map.md`)
- **Depends on**: `crypto-protocol` (`ChatCryptoCore`), `p2p-transport` (`ChatTransport`)
- **Targets**: `ChatRoomEngine`（核心 SDK 库）、`SecurityDrillCLI`（可执行安全边界重放演练工具 `security-drill`）

## Objective

提供无界面、无平台 UI 耦合的统一客户端引擎 SDK，作为所有前端（V1 macOS/iOS 原生 App，V2 CLI、MCP Server）的唯一业务入口。

引擎负责将 `ChatCryptoCore` 与 `ChatTransport` 组合起来：管理 2–8 人房间生命周期、按确定性角色自动完成两两混合后量子握手、维护每位成员的安全码与信任状态、执行“公钥变更强制阻断”、管理纯内存消息流与一键销毁，并承载面向全链路的 **V1–V5 自动化安全边界验证套件**。

## Tech Stack

- **Language**: Swift 6.4+（严格并发检查）
- **Minimum OS**: macOS 26.0+ / iOS 26.0+
- **Dependencies**: `ChatCryptoCore`、`ChatTransport`、`Foundation`（禁止引入 `SwiftUI` / `AppKit` / `UIKit`）

## Commands

```bash
# 构建无头聊天引擎
swift build --target ChatRoomEngine

# 运行引擎单元测试与 V1–V5 端到端攻防验证套件
swift test --filter ChatRoomEngineTests

# 单独运行 V1–V5 安全边界验证套件
swift test --filter SecurityBoundaryVerificationTests

# 执行全部可重放攻防演练（终端直观输出每步报文、安全码对比与拦截结果）
swift run security-drill --scenario all

# 按单个场景独立重放演练（snoop | mitm | tamper | replay | forward-secrecy | membership）
swift run security-drill --scenario replay
swift run security-drill --scenario mitm
```

## Project Structure

```text
Sources/ChatRoomEngine/
├── ChatRoomEngine.swift            # 对外主入口 actor（join/leave/send/verify/destroy）
├── ChatRoomConfig.swift            # 房间配置（profile、中继 URL、局域网开关、阅后即焚时长）
├── ChatEngineModels.swift          # PeerSessionSummary、ChatMessage、ChatEngineEvent
├── PairwiseSessionCoordinator.swift# 两两握手角色仲裁、会话状态表与棘轮路由
└── EphemeralMessageStore.swift     # 纯内存消息缓存、阅后即焚计时清理与显式擦除
Sources/SecurityDrillCLI/
├── main.swift                      # 命令行参数解析（--scenario、--json）与退出码汇总
└── DrillScenarios.swift            # 6 组可重复执行的端到端攻防演练脚本（调用真实 RelayServer + ChatRoomEngine）
Tests/ChatRoomEngineTests/
├── RoomLifecycleTests.swift        # 2–8 人加入/离开、历史隔离与退出停发测试
├── KeyChangeBlockingTests.swift    # 公钥变更强制阻断与显式重验测试
└── SecurityBoundaryVerificationTests.swift  # V1–V5 端到端可验证安全边界自动化实验
```

## Public Interface & Wire Contract

### 1. Headless Engine API (Consumed by Native App, Future CLI & MCP)

```swift
public struct PeerSessionSummary: Sendable, Equatable, Identifiable {
    public var id: String { peerId }
    public let peerId: String
    public let displayName: String?
    public let route: PeerRouteKind
    public let handshakeReady: Bool
    public let trustState: PeerTrustState
    public let safetyNumber: String?
}

public struct ChatMessage: Sendable, Equatable, Identifiable {
    public let id: UUID
    public let roomId: String
    public let senderPeerId: String
    public let text: String
    public let sentAt: Date
    public let expiresAt: Date?
    public let isOutgoing: Bool
}

public enum ChatEngineEvent: Sendable, Equatable {
    case roomJoined(roomId: String, localPeerId: String)
    case roomLeft(roomId: String)
    case peerUpdated(PeerSessionSummary)
    case peerLeft(peerId: String)
    case messageReceived(ChatMessage)
    case messageSent(ChatMessage, recipientCount: Int, blockedPeerIds: [String])
    case securityAlert(SecurityAlertEvent)
    case sessionDestroyed
}

public enum SecurityAlertEvent: Sendable, Equatable {
    case keyChangedBlocked(peerId: String, expected: String, observed: String)
    case invalidHandshakeSignature(peerId: String)
    case tamperedOrInvalidMessage(peerId: String)
    case replayedMessageDropped(peerId: String, sequence: UInt64)
}
```

### 2. Core Commands

```swift
public actor ChatRoomEngine {
    public nonisolated let events: AsyncStream<ChatEngineEvent>

    public init(
        config: ChatRoomConfig,
        keyStore: any KeyStore = InMemoryKeyStore(),
        trustStore: any TrustStore = InMemoryTrustStore(),
        transportFactory: @Sendable (ChatRoomConfig) -> any TransportAdapter
    ) throws

    public func localIdentitySummary() -> (peerId: String, fingerprint: String)
    public func joinRoom(roomId: String, displayName: String) async throws
    public func leaveRoom() async
    public func sendMessage(_ text: String) async throws -> ChatMessage
    public func verifyPeer(_ peerId: String) async throws
    public func acceptChangedKeyAndReverify(_ peerId: String) async throws
    public func destroySession() async
    public func snapshot() -> (peers: [PeerSessionSummary], messages: [ChatMessage])
}
```

### 3. Pairwise Handshake & Membership Rules

- **角色仲裁**：当房间内两个节点互相发现时，`localPeerId < remotePeerId` 的一方自动担任 **Initiator** 发送 `HandshakeInit`，另一方担任 **Responder** 回复 `HandshakeResponse`，彻底消除双端同时发起握手的竞态冲突。
- **公钥变更强制阻断**：若 `TrustStore` 对某成员返回 `.keyChanged`，引擎立即发出 `.securityAlert(.keyChangedBlocked(...))`，拒绝向该成员加密发送消息，并丢弃来自该成员的后续消息，直到用户显式调用 `acceptChangedKeyAndReverify(_:)`。
- **多人房间成员进出边界**：
  - 新成员加入只建立新会话，引擎永不向新成员同步内存里的历史消息。
  - 成员离开时，立即销毁其对应的棘轮状态并调用 `Zeroize` 清零会话密钥，后续消息不再向其加密分发。
- **会话销毁**：调用 `destroySession()` 时，立刻停止传输、清零所有内存消息和所有活跃棘轮会话、发出 `.sessionDestroyed`。

## Code Style

引擎对外只暴露不可变值类型快照与 `AsyncStream`，内部所有可变状态封装在 `ChatRoomEngine` actor 中；任何面向未来的 CLI/MCP 适配层无需关心底层锁或线程切换。

```swift
public func sendMessage(_ text: String) async throws -> ChatMessage {
    guard let roomId = activeRoomId else { throw ChatEngineError.notInRoom }
    var sentCount = 0
    var blocked: [String] = []

    for (peerId, var session) in sessions {
        if case .keyChanged = session.trustState {
            blocked.append(peerId)
            continue
        }
        guard session.isEstablished else { continue }
        let wireBytes = try session.encryptText(text, roomId: roomId)
        sessions[peerId] = session
        try await transport?.send(TransportFrame(
            roomId: roomId, fromPeerId: identity.peerId, toPeerId: peerId,
            kind: .chat, payload: wireBytes, timestampMs: nowMs()
        ))
        sentCount += 1
    }
    // ...record in ephemeral store & emit .messageSent
}
```

## Testing Strategy

- **Framework**: Swift Testing（`@Test`），位于 `Tests/ChatRoomEngineTests/`。
- **End-to-End Verifiable Security Suite (`SecurityBoundaryVerificationTests`)**:
  在测试进程内启动真实本地 `RelayServer`（`127.0.0.1:0`）并挂载 2–3 个真实 `ChatRoomEngine` 实例，自动化验证以下边界：
  - **V1（链路无明文 + 定长填充）**：拦截传输层发出的所有原始字节，断言不包含测试明文子串（如 `SECRET_TOKEN_9981`），且密文体对齐到固定填充档位。
  - **V2（恶意服务器窥探）**：开启 `RelayServer` 的 `snoopEnabled`，双方收发多条中文/英文消息后读取全部 `SnoopAuditRecord`，断言服务端记录中找不到任何明文，仅能观测到房间 ID、PeerID、时间戳与对齐长度。
  - **V3（MITM 攻击与安全码/钉扎对照）**：
    1. 未核验时在中继注入 MITM 密钥替换，验证攻击者可建立双边伪造会话（诚实证明“无核验则不防 MITM”），同时断言 Alice 与 Bob 的 `safetyNumber` 明显不同；
    2. 正常完成握手并调用 `verifyPeer` 钉扎公钥后，再次触发 MITM 替换，断言客户端发出 `.keyChangedBlocked` 告警并拒绝发送消息。
  - **V4（篡改与重放拦截）**：通过 `RelayServer` 触发 `tamperNextChatFrame` 与 `replayLastChatFrame`，断言接收端分别发出 `.tamperedOrInvalidMessage` 与 `.replayedMessageDropped` 且不向 UI 投递脏消息。
  - **V5（多人进出与历史隔离）**：Alice 和 Bob 对话 3 条后 Charlie 加入房间，断言 Charlie 收不到前 3 条历史消息；Charlie 离开后 Alice 发第 4 条，断言 Charlie 的引擎收不到且无法解密第 4 条。
- **Executable Replayable Drills (`security-drill`)**:
  复用与 `SecurityBoundaryVerificationTests` 相同的真实本地 `RelayServer` 与 `ChatRoomEngine` 场景，支持单场景或全量重复执行并输出可读报告（及可选 `--json` 机器可读报告）：
  1. `snoop`（V1/V2）：发送短/长两条含标记词消息，打印服务端看到的原始密文、固定填充长度档位和可见元数据。
  2. `mitm`（V3）：先在未核验态触发公钥替换并打印双方不一致的 60 位安全码；再演示正常核验钉扎后重新注入 MITM 并触发 `.keyChangedBlocked` 阻断。
  3. `tamper`（V4）：触发单比特密文翻转，展示接收端 AEAD 验签失败并丢弃。
  4. `replay`（V4）：把已送达的合法密文原样重投，展示接收端防重放窗口拦截并丢弃。
  5. `forward-secrecy`（V5）：导出第 5 条消息密钥与当前链状态，尝试解密第 1–4 条历史密文，输出 `0/4` 解密成功。
  6. `membership`（V5 房间边界）：演示 Charlie 迟到进房看不了历史、退房后收不到后续消息。

## Boundaries

- **Always**:
  - 保持引擎 100% 无 UI 依赖，所有状态变更通过 `ChatEngineEvent` 输出。
  - 对处于 `.keyChanged` 状态的成员默认阻断发送与接收，绝不静默降级。
  - 每次 `leaveRoom()` / `destroySession()` 显式清理内存消息与会话密钥。
- **Ask first**:
  - 新增持久层落盘能力、改变最大房间成员数或更改事件流公开结构。
- **Never**:
  - 引入 `SwiftUI`、`AppKit`、`UIKit` 或把聊天正文写入磁盘/日志。
  - 允许未完成签名的握手包进入消息加解密状态。

## Success Criteria

1. `swift test --filter ChatRoomEngineTests` 全部通过，V1–V5 自动化验证用例 100% 稳定复现预期结果。
2. 3 个引擎实例加入同一房间，彼此自动完成无竞态的两两混合后量子握手并互相收发消息，新加入成员与退出成员严格隔离。
3. 公钥突变后，发送消息被阻断并准确返回 `blockedPeerIds` 与 `.keyChangedBlocked` 告警事件。
4. `destroySession()` 调用后，引擎快照中消息数为 0、活跃会话数为 0。
5. `ChatRoomEngine` 的 `Package.swift` 目标定义不含任何苹果 UI 框架依赖。
6. `swift run security-drill --scenario all` 返回退出码 `0`，且可连续重复运行无端口冲突、无残留状态；每个单场景参数（`snoop`、`mitm`、`tamper`、`replay`、`forward-secrecy`、`membership`）均可独立重放。

## Out of Scope (Deferred)

- **离线消息队列与异步收件箱（类似 Signal 预密钥服务器）**：V1 聚焦在线 P2P/中继实时聊天室，离线预密钥投递排入 V2。
- **CLI 与 MCP 适配层实现**：接口已按无头事件流设计完毕，具体命令行与 MCP Server 包装排入 V2。
- **实时语音通话状态机**：已预留 `.callSignal` 帧通道，信令与媒体编排排入 V2。

## Open Questions

None — 引擎无头接口、角色仲裁与 V1–V5 自动化验证目标已确定。
