# Spec: Pluggable P2P & Relay Transport Layer (`p2p-transport`) — V1

- **Capability Map ID**: `p2p-transport` (see `spec/capability-map.md`)
- **Depends on**: `relay-server`（仅依赖 `RelayWireContract` 线级信封契约）
- **Target Name**: `ChatTransport`

## Objective

提供与密码学和界面完全解耦的可插拔网络传输层，负责在房间成员之间收发不透明字节帧。

模块默认采用“局域网 Bonjour/TLS 直连优先，跨网或直连失败自动回退零信任 RelayServer”的混合路由策略，同时暴露统一的 `TransportAdapter` 协议和帧类型扩展位（含预留的 `callSignal`），确保未来可以无缝插拔 WebRTC、蓝牙或实时语音媒体通道。

## Tech Stack

- **Language**: Swift 6.4+（严格并发检查）
- **Minimum OS**: macOS 26.0+ / iOS 26.0+
- **Frameworks**: 系统原生 `Network`（`NWBrowser`、`NWListener`、`NWConnection`、`NWProtocolFramer`）与 `Foundation`
- **Dependencies**: 仅依赖同仓库内的 `RelayWireContract`（禁止依赖 `ChatCryptoCore`）

## Commands

```bash
# 构建传输层模块
swift build --target ChatTransport

# 运行传输层单元测试与本地环回路由测试
swift test --filter ChatTransportTests
```

## Project Structure

```text
Sources/ChatTransport/
├── TransportAdapter.swift          # TransportAdapter 协议、TransportFrame 与 TransportEvent
├── LanDirectTransport.swift        # Bonjour (_p2pchat._tcp) 发现 + 长度前缀分帧直连适配器
├── RelayWebSocketTransport.swift   # 基于 RelayWireContract v1 的 WebSocket 中继适配器
├── HybridTransportRouter.swift     # 直连优先 + 中继回退路由器与链路状态追踪
└── TransportError.swift            # 强类型传输错误定义
Tests/ChatTransportTests/
├── RelayTransportTests.swift       # 对接真实本地 RelayServer 的连接、重连与转发测试
├── LanDirectTransportTests.swift   # 本地直连建链与分帧收发测试
└── HybridRouterTests.swift         # 直连优先、直连中断自动无缝切回中继测试
```

## Public Interface & Wire Contract

### 1. Pluggable Transport Protocol

```swift
public enum PeerRouteKind: String, Sendable, Equatable {
    case lanDirect
    case relayFallback
}

public struct TransportFrame: Sendable, Equatable {
    public let roomId: String
    public let fromPeerId: String
    public let toPeerId: String?
    public let kind: RelayFrameKind   // .handshake | .chat | .control | .callSignal
    public let payload: Data
    public let timestampMs: Int64
}

public enum TransportEvent: Sendable, Equatable {
    case connected(PeerRouteKind)
    case disconnected(PeerRouteKind, reason: String)
    case peersUpdated([String])
    case routeChanged(peerId: String, route: PeerRouteKind)
    case frameReceived(TransportFrame)
}

public protocol TransportAdapter: Sendable {
    var events: AsyncStream<TransportEvent> { get }
    func start(roomId: String, localPeerId: String) async throws
    func stop() async
    func send(_ frame: TransportFrame) async throws
}
```

### 2. LAN Direct Framing Contract

- **Bonjour Service Type**: `_p2pchat._tcp`，TXT Record 仅携带 `v=1`、`roomHash=<SHA256(roomId)[0..<8]>`（避免在局域网明文广播原始房间口令）与 `peerId=<localPeerId>`。
- **Binary Framing**: `UInt32(bigEndian jsonLength) || UTF8(RelayEnvelope JSON)`，复用 `RelayEnvelope` 结构，单帧上限 64 KB。
- **Routing Rule (`HybridTransportRouter`)**:
  - 启动时并行激活 `LanDirectTransport`（若配置开启）与 `RelayWebSocketTransport`（若配置了中继 URL）。
  - 向指定 `toPeerId` 发送帧时：若存在活跃的局域网直连句柄，优先通过 `LanDirectTransport` 直发；直发失败或不存在直连时，立即回退 `RelayWebSocketTransport` 并通过 `.routeChanged` 通知上层。
  - 若同一帧同时从两条链路到达，由上层协议序号天然去重，传输层保持无状态透传。

## Code Style

传输层全部采用 `actor` 管理连接表和 `AsyncStream.Continuation`，保证断连和 `stop()` 时正确关闭所有 `NWConnection` 与 `Continuation`，避免任务泄漏。

```swift
public actor HybridTransportRouter: TransportAdapter {
    public nonisolated let events: AsyncStream<TransportEvent>
    private let continuation: AsyncStream<TransportEvent>.Continuation
    private let lanAdapter: (any TransportAdapter)?
    private let relayAdapter: (any TransportAdapter)?
    private var directPeers: Set<String> = []

    public func send(_ frame: TransportFrame) async throws {
        if let target = frame.toPeerId, directPeers.contains(target), let lanAdapter {
            do {
                try await lanAdapter.send(frame)
                return
            } catch {
                directPeers.remove(target)
                continuation.yield(.routeChanged(peerId: target, route: .relayFallback))
            }
        }
        guard let relayAdapter else { throw TransportError.noAvailableRoute }
        try await relayAdapter.send(frame)
    }
}
```

## Testing Strategy

- **Framework**: Swift Testing（`@Test`），位于 `Tests/ChatTransportTests/`。
- **Test Levels**:
  - **Mock 路由单测**：使用 `MockTransportAdapter` 验证直连命中、直连抛错自动切换至中继、以及 `.routeChanged` 事件准确发出。
  - **WebSocket 集成测试**：启动本地 `RelayServer`（临时端口），验证 `RelayWebSocketTransport` 完成 `join`、`peer_list`、定向 `relay_frame` 透传、以及服务端短暂重启后的指数退避重连。
  - **局域网直连环回测试**：验证 `LanDirectTransport` 长度前缀分帧器能正确拆包/粘包并拒绝超过 64 KB 的恶意超长帧。

## Boundaries

- **Always**:
  - 仅透传不透明 `Data` 载荷，不做任何内容解析或加密假设。
  - 局域网 Bonjour TXT Record 只放房间号哈希前缀，不广播明文房间口令。
  - 每次 `stop()` 彻底取消所有 `NWListener` / `NWBrowser` / `NWConnection` 与异步任务。
- **Ask first**:
  - 修改 Bonjour 服务类型、增加新传输协议依赖（如 libwebrtc）或更改最大帧尺寸限制。
- **Never**:
  - 引入 `ChatCryptoCore` 或任何 UI 框架依赖。
  - 在传输层将发送/接收的帧载荷写入磁盘缓存。

## Success Criteria

1. `swift test --filter ChatTransportTests` 全部通过，且无僵尸连接或挂起任务。
2. `HybridTransportRouter` 在局域网直连可用时优先走 `.lanDirect`，在直连断开时 500 ms 内自动切换至 `.relayFallback` 并发出 `.routeChanged` 事件。
3. `RelayWebSocketTransport` 与真实 `RelayServer` 联调时，两个节点可双向收发任意二进制载荷且字节完全一致。
4. `LanDirectTransport` 分帧测试正确处理连续粘包和半包，并在收到 > 64 KB 帧头时主动断开连接。
5. `Package.swift` 编译依赖确认 `ChatTransport` 零依赖 `ChatCryptoCore`。

## Out of Scope (Deferred)

- **公网 NAT 穿透（STUN / TURN / ICE / WebRTC DataChannel）**：V1 采用“局域网 Bonjour 直连 + 零信任密文中继”的稳定架构，跨公网打洞作为新的 `TransportAdapter` 实现排入 V2。
- **蓝牙 BLE Mesh 适配器**：受限于模拟器无法测真蓝牙，作为新的 `TransportAdapter` 排入 V2。
- **实时音频 RTP / SRTP 媒体流传输**：帧协议已预留 `callSignal`，媒体通道排入 V2。

## Open Questions

None — 混合直连优先与零加密依赖边界已明确。
