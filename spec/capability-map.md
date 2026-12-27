# Capability Map: P2P Encrypted ChatRoom — V1

## Overview

本项目采用组件化、无头核心与多前端解耦架构。V1 交付共享加密核心、零信任信令/中继服务、可插拔 P2P 传输层、无头聊天引擎 SDK，以及首个前端壳（macOS + iOS SwiftUI 原生应用）。

所有线级报文与密码算法均采用平台无关标准规范，确保 V2 扩展 CLI、MCP、Web 前端及加密语音通话能力时，无需重写底层协议或中继服务。

## Module Table

| Module id | Responsibility | Depends on | Spec file |
| --- | --- | --- | --- |
| `crypto-protocol` | 平台无关线级加密协议与纯密码学核心：`KeyStore`/`TrustStore` 协议、混合后量子握手（`XWingMLKEM768X25519` + `MLDSA65` + `Ed25519`）、安全码与公钥钉扎、逐条密钥棘轮、ChaChaPoly 认证加密与定长填充 | — | `spec/SPEC-crypto-protocol.md` |
| `relay-server` | 平台无关零信任 WebSocket 信令/房间发现与密文中继服务 + 可控恶意演示开关（日志窥探、公钥替换 MITM、字节篡改、重放注入） | — | `spec/SPEC-relay-server.md` |
| `p2p-transport` | 可插拔传输层抽象（`TransportAdapter`）：局域网 Bonjour/TLS 直连适配器 + RelayServer WebSocket 适配器 + 通用不透明帧路由（预留 `callSignal` 等扩展帧类型） | `relay-server`（仅线级信封契约） | `spec/SPEC-p2p-transport.md` |
| `chat-engine` | 无头客户端统一 SDK（`ChatRoomEngine`）：编排 2–8 人房间生命周期、两两 E2EE 会话、安全码核验状态机、纯内存消息销毁与 `AsyncStream` 事件流；承载 V1–V5 自动化测试与可执行重放演练工具（`security-drill`） | `crypto-protocol`, `p2p-transport` | `spec/SPEC-chat-engine.md` |
| `native-app` | V1 首个前端壳：SwiftUI 双端原生客户端（macOS + iOS）+ Apple Keychain 存储适配器 + 后台模糊遮罩 + Security Lab 可视化验证台（V6–V7） | `chat-engine` | `spec/SPEC-native-app.md` |

## Dependency Graph

```mermaid
flowchart TB
    CP["crypto-protocol"]
    RS["relay-server"]
    PT["p2p-transport"]
    CE["chat-engine"]
    NA["native-app (V1)"]
    V2_CLI["cli-client (V2)"]
    V2_MCP["mcp-adapter (V2)"]
    V2_WEB["web-client (V2, WASM/WebCrypto)"]

    RS -.线级信封契约.-> PT
    CP --> CE
    PT --> CE
    CE --> NA
    CE -.V2.-> V2_CLI
    CE -.V2.-> V2_MCP
    RS -.V2 跨语言互通.-> V2_WEB
    CP -.V2 线级协议互通.-> V2_WEB
```

## Build Order

`crypto-protocol`, `relay-server`（可并行） → `p2p-transport` → `chat-engine` → `native-app`

## Architectural Security Invariants

1. `relay-server` 禁止依赖 `crypto-protocol`，从编译依赖层保证服务端无法接触加解密逻辑。
2. `p2p-transport` 禁止依赖 `crypto-protocol`，传输层只搬运不透明字节帧，不感知聊天明文或密钥。
3. `chat-engine` 禁止依赖 `SwiftUI` / `AppKit` / `UIKit`，确保原生 App、未来 CLI 与 MCP 复用同一套状态机。
4. V1 明确延期范围：CLI 前端、MCP 适配层、Web 前端、实时加密语音/通话媒体流（均在各模块 Spec 的 `Out of Scope (Deferred)` 中登记）。
