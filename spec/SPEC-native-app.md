# Spec: Native macOS & iOS Client (`native-app`) — V1

- **Capability Map ID**: `native-app` (see `spec/capability-map.md`)
- **Depends on**: `chat-engine` (`ChatRoomEngine`)
- **Target Name**: `ChatRoomApp`（SwiftUI Multiplatform App：macOS 26.0+ & iOS 26.0+）

## Objective

作为 V1 的首个前端壳，提供简洁直观的 macOS 与 iOS 原生聊天室体验，把底层混合后量子加密、安全码核验、公钥突变阻断、终端防泄密保护以及可交互的 **Security Lab（安全边界验证台）** 清晰呈现给评审者与未来用户。

界面层严禁包含任何密码学或网络底层实现，仅通过 `ChatRoomEngine` 驱动状态，并注入 Apple Keychain 安全存储适配器。

## Tech Stack

- **Language**: Swift 6.4+
- **UI Framework**: SwiftUI（macOS 26.0+ / iOS 26.0+ 共享视图层）
- **System Frameworks**: `Security`（Keychain）、`CoreImage`（安全码二维码生成）、`OSLog`（严格脱敏日志）
- **Project Generation**: Xcode 原生 `.xcodeproj`（或通过 `xcodegen` 生成并纳入版本控制），通过本地 Swift Package 引用 `ChatRoomEngine`

## Commands

```bash
# 构建 macOS 原生应用
xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' build

# 构建 iOS 27 模拟器应用
xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-iOS -destination 'platform=iOS Simulator,name=iPhone 17' build

# 运行原生端存储适配器与终端防落盘单元测试（含 V6 检查）
xcodebuild -project App/ChatRoomApp.xcodeproj -scheme ChatRoomApp-macOS -destination 'platform=macOS' test

# 本机 macOS 双开两个隔离身份窗口进行面对面联调演示
open -n App/build/ChatRoomApp.app --args --profile alice
open -n App/build/ChatRoomApp.app --args --profile bob
```

## Project Structure

```text
App/
├── ChatRoomApp.xcodeproj/
├── Shared/
│   ├── ChatRoomApp.swift               # 应用入口、--profile 解析与 scenePhase 隐私监听
│   ├── Storage/
│   │   ├── KeychainKeyStore.swift      # KeyStore 实现（kSecAttrAccessibleWhenUnlockedThisDeviceOnly）
│   │   └── KeychainTrustStore.swift    # TrustStore 实现（按 profile 隔离钉扎指纹）
│   ├── ViewModels/
│   │   └── ChatRoomViewModel.swift     # @Observable 状态桥接，订阅 ChatRoomEngine.events
│   ├── Views/
│   │   ├── JoinRoomView.swift          # 无账号建房/入房页（房间号、昵称、中继地址、LAN 开关）
│   │   ├── ChatRoomView.swift          # 加密消息流、成员安全徽章、一键销毁与阅后即焚开关
│   │   ├── SafetyNumberSheet.swift     # 12 组 60 位安全码 + QR 二维码 + 钉扎确认按钮
│   │   ├── KeyChangeAlertView.swift    # 公钥突变红色阻断告警弹窗
│   │   ├── SecurityLabView.swift       # 可交互安全边界验证台（恶意中继控制 + 三层边界说明）
│   │   └── PrivacyBlurOverlay.swift    # 切后台/失焦自动模糊遮罩（防多任务截屏）
│   └── Support/
│       └── QRCodeGenerator.swift       # CoreImage 生成安全码二维码
└── Tests/
    ├── KeychainAdapterTests.swift      # Profile 隔离与 Keychain 读写删除测试
    └── EndpointZeroPersistenceTests.swift # V6 验证：会话销毁后沙箱零明文落盘
```

## Public Interface & UX Contracts

### 1. Security State Visibility (Mandatory UI Invariants)

用户必须一眼看清当前通信的真实安全状态，绝不允许用模糊的“已加密”文案掩盖风险：

- **未核验状态（黄色警告）**：显示 `未核验安全码 · 无法排除中间人窃听`，提供一键打开 `SafetyNumberSheet` 入口。
- **已核验状态（绿色锁定）**：用户完成带外核对并钉扎公钥后，显示 `已核验 · 端到端混合后量子加密`，并标注链路来源（`局域网直连` 或 `密文中继`）。
- **公钥突变状态（红色阻断）**：收到 `.keyChangedBlocked` 事件时，输入框对该成员禁用并弹出醒目红色横幅，展示“原钉扎指纹 vs 新观察指纹”，必须用户人工重新核对安全码后才可解除阻断。

### 2. Endpoint Hardening Rules (V6 & V7)

- **Keychain 保护**：长期身份私钥与钉扎指纹均使用 `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` 存储，禁止同步到 iCloud Keychain，按 `profile` 前缀隔离（方便同一台 Mac 上双开演示两个独立身份）。
- **纯内存消息**：不创建任何 SQLite、SwiftData、CoreData 或 UserDefaults 来保存聊天正文；支持一键“立即销毁会话”与可选阅后即焚定时（关闭 / 30 秒 / 5 分钟）。
- **输入与截屏防护**：消息输入框启用 `.autocorrectionDisabled(true)` 降低输入法预测缓存风险；监听 `scenePhase`（iOS）与窗口失焦/后台（macOS）自动覆盖 `PrivacyBlurOverlay`。
- **脱敏通知与日志**：OSLog 仅记录事件代码与截断 PeerID，严禁出现聊天正文或密钥字节。

### 3. Built-in Security Lab (Interactive Verification Console)

面向评审者与未来用户的内置面板（仅当连接到本地开启 `--enable-security-lab` 的中继服务时激活控制按钮）：

- **恶意服务器窥探视图（V2）**：实时展示中继服务看到的原始 JSON 信封（房间号、PeerID、时间戳、固定长度 Base64 密文），直观对照“服务端能看什么 vs 看不见什么”。
- **一键攻防触发（V3 / V4）**：支持一键触发“公钥替换 MITM 攻击”、“翻转下一条密文 1 比特”、“重放上一条密文”，并在聊天界面实时看到安全码变化、红色阻断或丢包安全告警。
- **一键前向保密与零落盘自检（V5 / V6）**：内置「前向保密自检」按钮（模拟第 5 条消息密钥泄漏并实时输出尝试解密第 1–4 条历史密文的 `0/4` 结果）与「扫描本机沙箱残留」按钮（销毁会话后扫描沙箱目录与 `UserDefaults`，直观报告 0 处明文残留）。
- **诚实安全边界卡片（V7）**：内置简明三层边界表（协议强保证 / 工程缓解 / 明确防不住：设备木马、本机内存调试器、对方录屏截屏、服务器连接元数据），杜绝“绝对安全”误导。

## Code Style

采用 Swift 6 `@MainActor @Observable` ViewModel 驱动 SwiftUI，视图保持声明式且轻量；所有安全状态颜色与文案收敛到枚举扩展，避免魔法字符串散落各处。

```swift
@MainActor
@Observable
public final class ChatRoomViewModel {
    public private(set) var peers: [PeerSessionSummary] = []
    public private(set) var messages: [ChatMessage] = []
    public private(set) var activeAlert: SecurityAlertEvent?

    private let engine: ChatRoomEngine
    private var eventTask: Task<Void, Never>?

    public func startListening() {
        eventTask = Task { [engine] in
            for await event in engine.events {
                handle(event)
            }
        }
    }
}
```

## Testing Strategy

- **Framework**: XCTest / Swift Testing，位于 `App/Tests/`。
- **Test Levels**:
  - **Keychain 适配器测试**：验证 `alice` 与 `bob` 两个 profile 在同机完全隔离、保存/读取/删除身份密钥和钉扎记录正确。
  - **V6 零落盘自动化检查**：完成一轮包含标记字符串 `ZERO_PERSIST_MARKER_7742` 的对话并触发 `destroySession()`，递归扫描应用临时目录、Documents、Caches 和 `UserDefaults`，断言标记字符串出现次数为 `0`。
  - **V7 人工验证清单**：在文档中附带本机 macOS 实测步骤（系统录屏、查看中继元数据表、使用 `lldb` 验证内存读取边界），作为“防不住的范围”的可复现证明。

## Boundaries

- **Always**:
  - 所有通信与加密逻辑必须委托给 `ChatRoomEngine`。
  - 界面显著区分“未核验”、“已核验”、“公钥突变阻断”三种信任态。
  - 切入后台立刻启用 `PrivacyBlurOverlay`。
- **Ask first**:
  - 增加本地历史消息加密落盘选项、接入推送通知（APNs）或引入第三方 UI 依赖。
- **Never**:
  - 在 UI 层直接操作原始加密密钥、绕过 `.keyChanged` 阻断或把消息正文写入日志/磁盘。
  - 在任何界面文案中宣称“绝对安全”或“无法破解”。

## Success Criteria

1. `xcodebuild` 同时通过 macOS 27.3 与 iOS 27.3 模拟器构建，0 编译错误。
2. 在本机 macOS 双开 `--profile alice` 与 `--profile bob` 两个窗口，无需注册登录即可输入同一房间号完成混合后量子建连与实时聊天，同时展示链路状态（局域网直连或中继）。
3. 双方打开 `SafetyNumberSheet` 看到完全一致的 60 位安全码与二维码；点击核验钉扎后徽章变为绿色“已核验”。
4. 在 `SecurityLabView` 触发 MITM、篡改和重放开关时，界面分别准确呈现公钥变更红色阻断或安全告警提示。
5. 在 `SecurityLabView` 点击「前向保密自检」稳定输出 `0/4` 历史解密结果；点击「一键销毁会话」后执行「扫描本机沙箱残留」与 `EndpointZeroPersistenceTests` 均确认 0 处明文残留（V6），且切后台时 `PrivacyBlurOverlay` 正常生效。

## Out of Scope (Deferred)

- **App Store 签名发布、Push 通知与后台保活**：V1 聚焦本机 macOS / iOS 模拟器可验证落地，商店发布与 APNs 排入 V2。
- **系统相机实时扫码核验**：V1 提供安全码展示、二维码生成与文本比对，真机相机扫码排入 V2。
- **加密本地聊天历史归档（可选开关）**：V1 坚持纯内存零落盘以最大化终端安全边界清晰度，加密归档排入 V2。

## Open Questions

None — 双端形态、多开隔离 profile、终端零落盘与内置 Security Lab 均已明确。
