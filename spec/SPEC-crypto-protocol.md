# Spec: Hybrid Post-Quantum E2EE Protocol (`crypto-protocol`) — V1

- **Capability Map ID**: `crypto-protocol` (see `spec/capability-map.md`)
- **Depends on**: None (`—`)
- **Target Name**: `ChatCryptoCore`

## Objective

提供无 UI、无网络依赖的端到端加密协议核心库与平台无关的线级报文规范。模块负责长期身份密钥管理、经典与后量子混合密钥协商、安全码计算与公钥钉扎、逐条前向保密棘轮、认证加密以及定长密文填充。

该模块是整个聊天室安全边界的密码学基座，供 `chat-engine`（V1 原生端、V2 CLI/MCP）直接调用；其线级二进制与 JSON 格式保持平台无关，以便 V2 Web 前端使用 WebCrypto/WASM 互通。

## Tech Stack

- **Language**: Swift 6.4+（严格并发检查 `StrictConcurrency`）
- **Minimum OS**: macOS 26.0+ / iOS 26.0+
- **Frameworks**: 仅使用系统原生 `CryptoKit` 与 `Foundation`（零第三方密码学依赖）
- **Cryptographic Primitives**:
  - 混合密钥封装：`CryptoKit.XWingMLKEM768X25519`（X25519 + NIST ML-KEM-768）
  - 混合身份签名：`CryptoKit.MLDSA65`（NIST FIPS 204）+ `CryptoKit.Curve25519.Signing`（Ed25519）
  - 密钥派生与棘轮：`CryptoKit.HKDF<SHA256>`
  - 消息认证加密：`CryptoKit.ChaChaPoly`（ChaCha20-Poly1305）
  - 指纹与安全码摘要：`CryptoKit.SHA256`

## Commands

```bash
# 构建加密核心模块
swift build --target ChatCryptoCore

# 运行加密核心单元测试（含 V4 篡改/重放与 V5 前向保密验证）
swift test --filter ChatCryptoCoreTests

# 生成覆盖率报告并检查关键路径覆盖
swift test --enable-code-coverage --filter ChatCryptoCoreTests
```

## Project Structure

```text
Sources/ChatCryptoCore/
├── Identity/
│   ├── IdentityKeyPair.swift       # Ed25519 + MLDSA65 长期身份密钥对与 PeerID 派生
│   ├── KeyStore.swift              # KeyStore 协议 + InMemoryKeyStore 默认实现
│   └── TrustStore.swift            # TrustStore 协议 + PeerTrustState + InMemoryTrustStore
├── Handshake/
│   ├── HandshakeMessages.swift     # HandshakeInit / HandshakeResponse 线级结构与规范序列化
│   ├── HandshakeSession.swift      # X-Wing 封装/解封装、双签验证与 RootKey 派生
│   └── SafetyNumber.swift          # 60 位安全码（12 组 5 位）与 QR 载荷生成
├── Ratchet/
│   ├── SymmetricRatchet.swift      # 逐条 HKDF 链推进、防重放序号窗口与乱序跳过密钥缓存
│   ├── Padding.swift               # 256 B / 1024 B / 4096 B 定长随机填充与去填充
│   └── EncryptedEnvelope.swift     # ChaChaPoly 封包/解包与 AAD 绑定
├── Support/
│   ├── Zeroize.swift               # 基于 memset_s 的敏感字节显式擦除工具
│   └── CryptoProtocolError.swift   # 强类型错误定义
Tests/ChatCryptoCoreTests/
├── HandshakeTests.swift
├── SafetyNumberAndPinningTests.swift
├── RatchetAndPaddingTests.swift
└── AdversarialCryptoTests.swift    # V4 篡改/重放测试、V5 历史消息前向保密测试
```

## Public Interface & Wire Contract

### 1. Storage Protocols (Dependency Injection)

```swift
public protocol KeyStore: Sendable {
    func loadIdentity(profile: String) throws -> IdentityKeyPair?
    func saveIdentity(_ identity: IdentityKeyPair, profile: String) throws
    func deleteIdentity(profile: String) throws
}

public enum PeerTrustState: Sendable, Equatable {
    case unverified(fingerprint: String)
    case verified(fingerprint: String, verifiedAt: Date)
    case keyChanged(expectedFingerprint: String, observedFingerprint: String)
}

public protocol TrustStore: Sendable {
    func trustState(for peerId: String, observedPublicKey: IdentityPublicKey, profile: String) throws -> PeerTrustState
    func pinVerifiedPeer(_ peerId: String, publicKey: IdentityPublicKey, profile: String) throws
    func removePin(for peerId: String, profile: String) throws
}
```

### 2. Wire Protocol v1 Specification (Platform-Neutral)

- **Protocol Version**: `UInt8 = 1`
- **PeerID Derivation**: `hex(SHA256("ChatRoom-v1-peerid" || ed25519Raw32 || mldsa65Raw)[0..<16])`（32 位小写十六进制字符串）。
- **Handshake Transcript & Signatures**:
  - `HandshakeInit` 包含：`version(1)`, `roomId`, `senderPeerId`, `senderEd25519Pub`, `senderMLDSA65Pub`, `ephemeralXWingPub`, `nonce32`, `sigEd25519`, `sigMLDSA65`。
  - 签名覆盖所有前置字段的大端定长规范字节序列（`CanonicalTranscript`），域分离前缀为 `"ChatRoom-v1-hs-init"`。
  - `HandshakeResponse` 包含：`version(1)`, `roomId`, `senderPeerId`, `senderEd25519Pub`, `senderMLDSA65Pub`, `xwingEncapsulated`, `nonce32`, `initTranscriptHash32`, `sigEd25519`, `sigMLDSA65`（域分离前缀 `"ChatRoom-v1-hs-resp"`）。
  - 双方必须验证 **Ed25519 与 ML-DSA-65 两枚签名均通过**；任一失败立即中止握手并返回 `.invalidSignature`。
- **Root & Chain Key Derivation**:
  - `transcriptHash = SHA256(canonicalInitBytes || canonicalRespBytes)`
  - `rootKey = HKDF-SHA256(ikm: xwingSharedSecret, salt: transcriptHash, info: "ChatRoom-v1-root", len: 32)`
  - 按 `PeerID` 字典序确定方向：较小 PeerID 发送链用 `"ChatRoom-v1-low-to-high"`，较大 PeerID 发送链用 `"ChatRoom-v1-high-to-low"`，防止反射攻击。
- **Safety Number**:
  - `digest = SHA256("ChatRoom-v1-safety" || min(pubBundleA, pubBundleB) || max(pubBundleA, pubBundleB))`
  - 迭代哈希派生 60 位十进制数字，格式化为 12 组 5 位数字；双方输入顺序无关，结果完全一致。
- **Fixed-Length Padding & AEAD Message Frame**:
  - 明文前置 2 字节大端无符号长度 `UInt16(plain.count)`，尾部补密码学安全随机字节，向上对齐到 `256`、`1024` 或 `4096` 字节档位（单条消息最大明文 4094 字节）。
  - 每条消息棘轮步进：`nextChainKey = HKDF(chainKey, info: "ChatRoom-v1-chain")`，`msgKey = HKDF(chainKey, info: "ChatRoom-v1-msg")`，`nonce12 = HKDF(msgKey, info: "ChatRoom-v1-nonce", len: 12)`。
  - `AAD = version(1) || roomIdUTF8 || senderPeerId || recipientPeerId || seq(UInt64 big-endian) || payloadType(UInt8)`。
  - 使用 `ChaChaPoly.seal(padded, using: msgKey, nonce: nonce12, authenticating: aad)` 输出 `ciphertext || tag(16)`。
  - 乱序接收窗口允许最多缓存 64 个跳过的 `msgKey`；任何已消费或小于窗口下界的序号一律判定为重放并抛出 `.replayedSequence`。

## Code Style

遵循 Swift 6 严格并发模型：所有公开值类型实现 `Sendable`，会话状态机为 `actor` 或显式 `~Copyable` / 受保护值类型，错误使用强类型 `CryptoProtocolError`，敏感字节使用后显式清零。

```swift
import CryptoKit
import Foundation

public enum Zeroize {
    public static func clear(_ data: inout Data) {
        data.withUnsafeMutableBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress, !rawBuffer.isEmpty else { return }
            _ = memset_s(baseAddress, rawBuffer.count, 0, rawBuffer.count)
        }
        data.removeAll(keepingCapacity: false)
    }
}

public func encapsulateHybrid(
    peerEphemeralPublicKeyRaw: Data
) throws -> (sharedSecret: SymmetricKey, encapsulated: Data) {
    let pubKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: peerEphemeralPublicKeyRaw)
    let result = try pubKey.encapsulate()
    return (result.sharedSecret, result.encapsulated)
}
```

- 禁止使用 `try!`、强制解包 `!` 处理任何外部输入字节。
- 所有 `Data` 编解码必须校验精确长度和协议版本号。
- 禁止在任何 `print` / `Logger` 语句中输出密钥、SharedSecret 或明文。

## Testing Strategy

- **Framework**: Swift Testing（`@Test`）与 XCTest 兼容，位于 `Tests/ChatCryptoCoreTests/`。
- **Coverage Target**: `ChatCryptoCore` 核心协议路径代码覆盖率 >= 90%，所有错误分支（签名篡改、版本号错误、公钥变更、重放、超长明文）均有显式用例。
- **Verification Mapping**:
  - **V3 (Crypto Layer)**: 模拟中间人替换握手公钥，验证双方 `SafetyNumber` 不同；验证钉扎后出现新公钥强制抛出 `.pinnedKeyMismatch`。
  - **V4 (Tamper & Replay)**: 翻转密文或 AAD 任意 1 比特均触发 `ChaChaPoly` 验证失败；重复投递已解密序号触发 `.replayedSequence`；超过 64 步乱序跳跃触发 `.sequenceWindowExceeded`。
  - **V5 (Forward Secrecy)**: 连续加密 5 条消息后仅保留第 5 步链状态与 `msgKey_5`，验证无法解密第 1–4 条历史密文，且第 1–4 条密文长度全部严格落在 `{256, 1024, 4096}` 字节档位（加上 16 字节 Poly1305 Tag）。

## Boundaries

- **Always**:
  - 使用 Apple 原生 `CryptoKit` 标准算法；每次握手验证 Ed25519 与 ML-DSA-65 双签。
  - 在 `destroy()` 或棘轮步进后立刻调用 `Zeroize.clear` 擦除旧密钥材料。
  - 对所有外部线级数据执行版本校验与长度上限校验。
- **Ask first**:
  - 修改线级协议版本号、更换加密套件、调整定长填充档位或引入任何外部 Swift Package 依赖。
- **Never**:
  - 手写底层密码学原语（椭圆曲线、格运算、AEAD、哈希）。
  - 在未验证签名或处于 `.keyChanged` 状态时静默继续加解密。
  - 引入 `SwiftUI`、`AppKit`、`UIKit` 或 `Network` 框架依赖。

## Success Criteria

1. `swift test --filter ChatCryptoCoreTests` 全部通过，0 警告、0 并发数据竞争错误。
2. 两个独立 `IdentityKeyPair` 完成 `XWingMLKEM768X25519` + 双签握手后，派生出一致的 `SafetyNumber` 并可双向加密/解密 UTF-8 文本与表情符号。
3. 自动化测试稳定复现并拦截：握手公钥篡改（`.invalidSignature`）、钉扎公钥变更（`.pinnedKeyMismatch`）、密文/AAD 单比特翻转（`.authenticationFailed`）、历史密文重放（`.replayedSequence`）。
4. 任意长度 <= 4094 字节的明文，其加密后密文体长度严格等于 `256`、`1024` 或 `4096` 字节（不含固定头与 16 字节 Tag）。
5. V5 前向保密单元测试证明：持有第 N 条消息密钥与最新链状态无法还原第 1..N-1 条历史明文。

## Out of Scope (Deferred)

- **完整 Double Ratchet（每轮对话动态 DH/KEM 自愈，Post-Compromise Security）**：V1 先落地稳定可验证的“混合后量子初始握手 + 逐条对称棘轮”；完整动态 PQ-DH 双棘轮排入 V2。
- **超过 4 KB 的大文件/图片分片加密**：V1 聚焦文本消息安全边界，分片流式加密排入 V2。
- **WebAssembly / WebCrypto 交叉互通测试向量导出**：V1 保持线级规范文档化，自动化跨语言测试向量排入 V2 Web 前端。

## Open Questions

None — 所有算法组合、存储注入方式与安全边界取舍均已确认。
