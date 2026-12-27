# Spec: Zero-Trust Signaling & Ciphertext Relay (`relay-server`) — V1

- **Capability Map ID**: `relay-server` (see `spec/capability-map.md`)
- **Depends on**: None (`—`)
- **Targets**: `RelayWireContract`（轻量共享信封库）、`RelayServerLib`（可嵌入服务库）、`RelayServerCLI`（独立命令行可执行程序）

## Objective

提供一个平台无关、默认不可信（Zero-Trust）的 WebSocket 信令与密文中继服务，用于跨网段或局域网直连失败时的用户发现、房间成员同步和密文帧转发。

同时，服务端内置可控的“恶意服务器演示开关”（默认关闭），让评审者与用户在本地实测验证 V2（服务器偷窥仅见密文与元数据）、V3（服务器主动替换公钥发动 MITM）和 V4（服务器篡改密文或重放旧包）。

## Tech Stack

- **Language**: Swift 6.4+（严格并发检查）
- **Minimum OS**: macOS 26.0+（`RelayWireContract` 同时兼容 macOS 26.0+ 与 iOS 26.0+）
- **Frameworks**: 仅使用系统原生 `Network`（`NWListener` + `NWProtocolWebSocket`）与 `Foundation`（零第三方网络依赖，确保离线可构建、编译迅速）
- **Wire Format**: UTF-8 JSON over WebSocket Text Frames（跨平台兼容原生 Swift、CLI、MCP 与未来 Web 浏览器 `WebSocket` API）

## Commands

```bash
# 构建线级契约、服务端库与 CLI
swift build --target RelayWireContract
swift build --target RelayServerLib
swift build --product relay-server

# 运行中继服务单元测试与恶意行为注入测试
swift test --filter RelayServerTests

# 启动本地中继服务（标准零信任模式）
swift run relay-server --host 127.0.0.1 --port 8765

# 启动本地中继服务并开启审计窥探演示日志（V2 实验）
swift run relay-server --host 127.0.0.1 --port 8765 --snoop-log
```

## Project Structure

```text
Sources/RelayWireContract/
└── RelayEnvelope.swift             # 平台无关 v1 信封结构、FrameKind 与错误码定义
Sources/RelayServerLib/
├── RelayServer.swift               # NWListener WebSocket 服务生命周期（支持 port=0 临时端口）
├── RoomRegistry.swift              # 内存态房间成员表（每房最多 8 人，断连自动清理）
├── AdversarialInterceptor.swift    # 可控恶意演示拦截器（Snoop / MITM / Tamper / Replay）
└── SnoopAuditRecord.swift          # 服务端可观测日志模型（明文还原尝试 + 元数据记录）
Sources/RelayServerCLI/
└── main.swift                      # 命令行参数解析、信号处理与本地控制接口
Tests/RelayServerTests/
├── RelayRoomRoutingTests.swift
└── AdversarialRelayTests.swift     # 验证 snoop、MITM 替换、单比特篡改与重放触发
```

## Public Interface & Wire Contract

### 1. Platform-Neutral WebSocket JSON Envelope (v1)

所有客户端（V1 原生端，V2 CLI / MCP / Web）通过单条 WebSocket 连接收发以下 JSON 信封：

```json
{
  "v": 1,
  "type": "join | leave | peer_list | relay_frame | error | admin_config",
  "roomId": "room-demo-01",
  "fromPeerId": "a1b2c3d4e5f60718...",
  "toPeerId": "9988776655443322...",
  "frameKind": "handshake | chat | control | callSignal",
  "payloadBase64": "<opaque-bytes>",
  "tsMs": 1735270000000,
  "peers": ["peerA", "peerB"],
  "errorCode": "room_full | invalid_envelope | peer_not_found"
}
```

### 2. Swift Contract (`RelayWireContract`)

```swift
public enum RelayEnvelopeType: String, Codable, Sendable {
    case join
    case leave
    case peerList = "peer_list"
    case relayFrame = "relay_frame"
    case error
    case adminConfig = "admin_config"
}

public enum RelayFrameKind: String, Codable, Sendable {
    case handshake
    case chat
    case control
    case callSignal
}

public struct RelayEnvelope: Codable, Sendable, Equatable {
    public let v: Int
    public let type: RelayEnvelopeType
    public let roomId: String
    public let fromPeerId: String
    public let toPeerId: String?
    public let frameKind: RelayFrameKind?
    public let payloadBase64: String?
    public let tsMs: Int64
    public let peers: [String]?
    public let errorCode: String?
}
```

### 3. Adversarial Demo Configuration (`RelayServerLib`)

```swift
public struct AdversarialConfig: Codable, Sendable, Equatable {
    public var snoopEnabled: Bool = false
    public var mitmKeySubstitutionEnabled: Bool = false
    public var tamperNextChatFrame: Bool = false
    public var replayLastChatFrame: Bool = false
}
```

- **MITM 演示边界说明**：服务端本身**不依赖 `ChatCryptoCore`**。当 `mitmKeySubstitutionEnabled == true` 时，`AdversarialInterceptor` 使用一个完全独立的测试侧注入钩子（`MitmFrameRewriter` 闭包）或标准未认证字节替换器来模拟外部攻击者替换握手载荷，保持 `RelayServerLib` 对加密核心的零编译依赖。
- **Admin Config 安全约束**：`admin_config` 仅当服务端启动时显式传入 `--enable-security-lab` 且连接来自回环地址（`127.0.0.1` / `::1`）时才生效；生产/普通模式下直接拒绝该帧。

## Code Style

服务端全部状态由 `actor` 隔离，不共享可变全局状态，所有网络回调通过 `AsyncStream` 或 `Task` 切回并发域，严格限制单帧大小（<= 64 KB）防止内存耗尽。

```swift
public actor RoomRegistry {
    public static let maxPeersPerRoom = 8
    private var rooms: [String: [String: ClientConnection]] = [:]

    public func join(roomId: String, peerId: String, connection: ClientConnection) throws -> [String] {
        var members = rooms[roomId, default: [:]]
        if members[peerId] == nil && members.count >= Self.maxPeersPerRoom {
            throw RelayError.roomFull
        }
        members[peerId] = connection
        rooms[roomId] = members
        return Array(members.keys).sorted()
    }
}
```

## Testing Strategy

- **Framework**: Swift Testing（`@Test`），位于 `Tests/RelayServerTests/`。
- **Test Levels**:
  - **单元测试**：`RoomRegistry` 加入/退出、8 人上限拒绝第 9 人、定向转发 vs 房间广播、超长帧（> 64 KB）与非法 JSON 拒绝。
  - **真实 Socket 集成测试**：在 `127.0.0.1:0`（系统分配临时端口）启动真实 `RelayServer`，用多个 WebSocket 客户端完成建房、转发和断连清理。
  - **恶意拦截测试**：验证 `snoopEnabled` 能产出包含元数据与不可读乱码载荷的 `SnoopAuditRecord`；验证 `tamperNextChatFrame` 精准翻转密文 1 比特；验证 `replayLastChatFrame` 按原样重投上一帧；验证非回环或未启用 `--enable-security-lab` 时拒绝 `admin_config`。

## Boundaries

- **Always**:
  - 将 `payloadBase64` 视为完全不透明数据，仅校验大小上限与合法 Base64 编码。
  - 所有房间状态纯内存维护，服务端退出后零磁盘持久化。
  - 默认关闭全部 `AdversarialConfig` 演示开关。
- **Ask first**:
  - 修改 `RelayEnvelope` v1 JSON 字段名、扩大单房人数上限或引入外部服务端框架（如 Vapor / SwiftNIO）。
- **Never**:
  - 让 `RelayWireContract` 或 `RelayServerLib` 依赖 `ChatCryptoCore`。
  - 将转发的聊天载荷写入磁盘文件或数据库。
  - 在未显式开启 `--enable-security-lab` 时允许远程修改恶意演示配置。

## Success Criteria

1. `swift test --filter RelayServerTests` 全部通过，且 `Package.swift` 中 `RelayServerLib` 无 `ChatCryptoCore` 依赖。
2. 8 个并发 WebSocket 客户端加入同一房间成功并互相收到 `peer_list`；第 9 个客户端收到 `errorCode == "room_full"`。
3. 定向 `relay_frame`（指定 `toPeerId`）仅投递给目标 Peer，不泄漏给同房间其他成员；客户端断开后 1 秒内从 `RoomRegistry` 清理并通知其余成员。
4. 开启 `snoopEnabled` 后，服务端审计缓冲区准确记录时间、房间号、发送者/接收者 ID、字节长度及不可读密文摘要。
5. 开启 `tamperNextChatFrame` 与 `replayLastChatFrame` 后，接收端按预期分别收到 1 比特翻转帧与重复历史帧。

## Out of Scope (Deferred)

- **TLS / WSS 证书自动签发与公网反向代理配置**：V1 本地开发支持明文 `ws://127.0.0.1` 与自定义 TLS 配置，公网生产部署由反向代理（Caddy/Nginx）终结 WSS，排入运维文档/V2。
- **多节点集群水平扩展与 Redis Pub/Sub**：V1 定位单实例轻量信令与中继，多节点扩展排入 V2。
- **抗流量分析的混淆路由（Onion/Mixnet）**：V1 明确将“服务端可见连接元数据”作为诚实安全边界公开并验证，匿名路由排入 V2。

## Open Questions

None — 零信任约束与可控演示开关权限边界已明确。
