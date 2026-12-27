<p align="center">
  <img src="docs/assets/app-icon-rounded.png" width="128" height="128" alt="ChatRoom App Icon" />
</p>

# ChatRoom — 模块化 Apple 原生混合后量子 P2P 加密聊天室（macOS 26+ / iOS 26+）

**ChatRoom** 是一个围绕“最大化降低聊天数据在发送端、传输过程、中间服务与接收端四个环节的泄漏风险”设计的模块化端到端加密聊天室原型。本项目**绝不宣称“绝对安全”**，而是将全部安全边界收敛为可执行、可重复运行的自动化测试、命令行重放演练（`security-drill`）以及原生应用内置的交互式 **Security Lab（安全边界验证台）**。

- **面向所有读者的科普与调研文档**：请访问 **[GitHub Wiki 文档中心](https://github.com/AmatsuZero/ChatRoom/wiki)**（零密码学基础可读，涵盖端到端加密原理、蓝牙去中心化与原生方案调研对比、后量子加密解析、安全边界全景与术语速查表）。
- **工程白皮书与模块规范**：详细安全威胁建模与 Mermaid 流程图见 [docs/p2p-encrypted-chatroom-security-design.md](docs/p2p-encrypted-chatroom-security-design.md)，各模块契约见 [spec/capability-map.md](spec/capability-map.md)。

---

## 模块化零信任架构（编译期强隔离）

项目划分为 5 个独立模块，并通过 `Package.swift` 在**编译期锁死零信任边界**（中继服务器与传输层均无法引用密码学核心；无头引擎与任何 UI 框架解耦，便于 V2 直接复用接入 CLI、MCP Server、Web 或实时语音信令）：

```text
ChatRoomApp (macOS 26+ / iOS 26+ SwiftUI + Keychain + Security Lab)
      │
      ▼
ChatRoomEngine (无头编排引擎：2–8 人房间、确定性握手仲裁、公钥突变强阻断、纯内存消息)
   ├──▶ ChatCryptoCore (Ed25519 + ML-DSA-65 双签、X-Wing 混合后量子握手、60 位安全码、定长填充、逐条 HKDF 棘轮 + ChaChaPoly)
   └──▶ ChatTransport (可插拔 TransportAdapter：Bonjour 局域网直连优先 + WebSocket 中继自动回退，零密码学依赖)
              │
              ▼ (RelayWireContract v1 平台无关信封，含预留 .callSignal)
        RelayServerLib / relay-server (纯内存零信任密文中继 + 仅限本地回环开启的 Security Lab 对抗钩子，零密码学依赖)
```

---

## 环境要求

- **操作系统**：macOS 26.0+（本机已验证 macOS 27.3 / Xcode 27.3 / Swift 6.4+）
- **工具**：Xcode 26+（含 iOS 26+ Simulator）、`xcodegen`（如需修改 `App/project.yml` 后重新生成 `.xcodeproj`）

---

## 快速构建与验证

### 1. 运行全部无头模块单元测试（含 V1–V5 端到端安全边界套件）

```bash
swift test
```

覆盖：
- `ChatCryptoCoreTests`：混合后量子握手、双签校验、60 位安全码、钉扎公钥突变拒签、256/1024/4096 B 定长填充、AEAD 篡改/防重放、前向保密自检（`0/4`）。
- `RelayServerTests`：8 人满房限制（第 9 人返回 `room_full`）、定向转发隔离、断连清理、可控窥探/单比特翻转/重放及非授权 `admin_config` 拒绝。
- `ChatTransportTests`：真实 WebSocket 中继收发与自动重连、长度前缀防粘包/半包/超长帧拦截、局域网直连回环、混合路由直连优先与故障回退。
- `ChatRoomEngineTests`：3 人房间无竞态建连、迟到与离房历史隔离、公钥突变强阻断与重验恢复，以及 V1–V5 端到端安全边界套件。

### 2. 运行可重放命令行攻防演练（`security-drill`）

每次运行均在进程内启动真实本地 `RelayServer`（绑定随机临时端口 `0`）与真实 `ChatRoomEngine`，支持连续重复执行且无端口冲突：

```bash
# 运行全部 6 组演练（snoop | mitm | tamper | replay | forward-secrecy | membership）
swift run security-drill --scenario all

# 单独重放某一场景
swift run security-drill --scenario mitm
swift run security-drill --scenario replay

# 输出机器可读 JSON 报告
swift run security-drill --scenario all --json
```

### 3. 启动独立本地中继服务器（用于原生 App 双开联调）

```bash
# 生产/纯净模式（默认关闭所有演练钩子，拒绝一切 admin_config）
swift run relay-server --host 127.0.0.1 --port 8765

# 本地安全演练模式（仅接受来自 127.0.0.1 / ::1 的 Security Lab 指令）
swift run relay-server --host 127.0.0.1 --port 8765 --snoop-log --enable-security-lab
```

### 4. 构建并测试 macOS 与 iOS 原生应用

```bash
# 若修改了 App/project.yml，可重新生成工程：
xcodegen generate --spec App/project.yml

# 构建并运行 macOS 应用及原生测试（含 Keychain Profile 隔离与 V6 零落盘扫描测试）
xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' test

# 构建 iOS Simulator 应用
xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-iOS -destination 'platform=iOS Simulator,name=iPhone 18 Pro' build
```

### 5. 本机 macOS 双开隔离身份联调演示

编译出 `ChatRoomApp.app` 后，可使用 `--profile` 在同一台 Mac 上启动两个完全隔离 Keychain 身份与钉扎记录的独立窗口：

```bash
# 窗口 1（Alice）
open -n /path/to/ChatRoomApp.app --args --profile alice

# 窗口 2（Bob）
open -n /path/to/ChatRoomApp.app --args --profile bob
```

输入相同房间号与本地中继地址（`ws://127.0.0.1:8765`）即可自动完成混合后量子握手并互发加密消息；点击成员可打开 **60 位安全码与二维码** 完成核验钉扎，点击工具栏 **Security Lab** 可实时观察中继窥探视角并一键触发篡改、重放、V5 前向保密与 V6 零落盘扫描。

---

## V1–V7 可验证安全边界对照表

| 编号 | 验证目标 | 验证方式 | 实测结论与诚实边界 |
| --- | --- | --- | --- |
| **V1** | 链路无明文 + 定长填充 | `SecurityBoundaryVerificationTests` / `security-drill --scenario snoop` | 传输层抓包明文命中 `0`；密文严格对齐 `256 / 1024 / 4096 B` 档位（粗粒度流量频次仍可见）。 |
| **V2** | 恶意中继服务器窥探 | `security-drill --scenario snoop` / App 内 `Security Lab` | 服务端仅见房间号、PeerID、时间戳与 Base64 密文，看不到消息正文与昵称（**但仍可见连接元数据**）。 |
| **V3** | MITM 公钥替换对照 | `security-drill --scenario mitm` / `KeyChangeBlockingTests` | **未核验态**：主动 MITM 可建伪造会话，但双方 60 位安全码明显分歧；**已钉扎态**：公钥突变立刻触发 `.keyChangedBlocked` 强阻断且发信送达 `0` 人。 |
| **V4** | 密文篡改与历史重放 | `security-drill --scenario tamper` & `replay` / `Security Lab` | 单比特翻转触发 AEAD 验签失败并自动回滚棘轮不失步；历史合法密文重投被序号窗口拦截丢弃。 |
| **V5** | 前向保密与成员进出隔离 | `security-drill --scenario forward-secrecy` & `membership` / `Security Lab` | 第 5 条密钥与后续链泄露后破解第 1–4 条历史密文 `0/4`；迟到者收到 `0` 条历史，退房者立刻停止分发并清零棘轮。 |
| **V6** | 终端零落盘与防窥 | `EndpointZeroPersistenceTests` / `Security Lab` V6 扫描 / 切后台测试 | 带特征词对话并执行「一键销毁会话」后，递归扫描 `tmp`/`Documents`/`Caches` 与 `UserDefaults` 残留 `0` 处；切后台或失焦自动覆盖 `PrivacyBlurOverlay`。 |
| **V7** | 明确防不住的边界（诚实证明） | App 内 `Security Lab` 三层边界卡片 + 人工复现检查 | 端到端加密**无法阻止**：1) 已植入木马/内存调试器（如本机 `lldb` 读取进程明文内存）的受控终端；2) 接收方系统录屏或外部相机拍屏；3) 中继可观测的连接关系与时间戳元数据；4) 用户跳过首次带外安全码核验时的主动 MITM。 |

---

## V2 演进预留（不在 V1 范围）

- **多前端复用**：`ChatRoomEngine` 已保持 100% 无 UI 依赖，V2 可直接封装独立 CLI 客户端与 MCP Server。
- **实时加密通话**：`RelayFrameKind.callSignal` 与 `PayloadType.callSignal` 通道已在协议层预留。
- **更高阶协议与网络匿名**：双向 DH Double Ratchet 自愈、跨公网 ICE/QUIC 打洞与洋葱元数据隐藏计划在 V2 迭代。
