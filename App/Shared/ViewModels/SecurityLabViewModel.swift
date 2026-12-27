import ChatCryptoCore
import Foundation
import Observation
import RelayWireContract

public struct SandboxScanReport: Sendable, Equatable {
    public let marker: String
    public let scannedFileCount: Int
    public let scannedUserDefaultsKeys: Int
    public let matchedLocations: [String]
    public let scannedAt: Date

    public var markerFoundCount: Int { matchedLocations.count }
    public var passed: Bool { matchedLocations.isEmpty }
}

/// Recursively inspects the app's local sandbox directories (`tmp`, `Documents`, `Caches`)
/// and `UserDefaults.standard` for plaintext residue (V6 verification).
public enum SandboxZeroPersistenceScanner {
    public static func defaultDirectories() -> [URL] {
        let fm = FileManager.default
        #if os(iOS)
        var dirs: [URL] = [URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)]
        if let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
            dirs.append(docs)
        }
        if let caches = fm.urls(for: .cachesDirectory, in: .userDomainMask).first {
            dirs.append(caches)
        }
        return dirs
        #else
        if ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil {
            var dirs: [URL] = [URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)]
            if let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
                dirs.append(docs)
            }
            if let caches = fm.urls(for: .cachesDirectory, in: .userDomainMask).first {
                dirs.append(caches)
            }
            return dirs
        }

        let bundleId = Bundle.main.bundleIdentifier ?? "com.chatroom.app.macos"
        // Unsandboxed macOS: scan strictly app-scoped directories so we never crawl unrelated user files.
        var dirs: [URL] = [
            URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
                .appendingPathComponent(bundleId, isDirectory: true)
        ]
        if let caches = fm.urls(for: .cachesDirectory, in: .userDomainMask).first {
            dirs.append(caches.appendingPathComponent(bundleId, isDirectory: true))
        }
        if let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            dirs.append(appSupport.appendingPathComponent(bundleId, isDirectory: true))
        }
        return dirs
        #endif
    }

    public static func scan(
        forMarker marker: String,
        directories: [URL] = defaultDirectories(),
        userDefaults: UserDefaults = .standard,
        maxFileBytes: Int = 2 * 1024 * 1024,
        maxFilesToScan: Int = 2_000
    ) -> SandboxScanReport {
        guard !marker.isEmpty else {
            return SandboxScanReport(
                marker: marker,
                scannedFileCount: 0,
                scannedUserDefaultsKeys: 0,
                matchedLocations: [],
                scannedAt: Date()
            )
        }

        let needle = Data(marker.utf8)
        let fm = FileManager.default
        var scannedFiles = 0
        var matches: [String] = []

        for dir in directories where fm.fileExists(atPath: dir.path) {
            guard let enumerator = fm.enumerator(
                at: dir,
                includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey],
                options: [.skipsHiddenFiles]
            ) else {
                continue
            }

            while let next = enumerator.nextObject() as? URL {
                if scannedFiles >= maxFilesToScan {
                    break
                }
                guard
                    let values = try? next.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                    values.isRegularFile == true
                else {
                    continue
                }
                if let size = values.fileSize, size > maxFileBytes {
                    continue
                }
                scannedFiles += 1
                if let data = try? Data(contentsOf: next), data.range(of: needle) != nil {
                    matches.append("file:\(next.path)")
                }
            }
        }

        let defaultsDict = userDefaults.dictionaryRepresentation()
        for (key, value) in defaultsDict {
            if key.contains(marker) || String(describing: value).contains(marker) {
                matches.append("UserDefaults:\(key)")
            }
        }

        return SandboxScanReport(
            marker: marker,
            scannedFileCount: scannedFiles,
            scannedUserDefaultsKeys: defaultsDict.count,
            matchedLocations: matches,
            scannedAt: Date()
        )
    }
}

@MainActor
@Observable
public final class SecurityLabViewModel {
    public var snoopEnabled: Bool = false
    public var mitmEnabled: Bool = false
    public var lastActionMessage: String?

    public private(set) var forwardSecrecyReport: ForwardSecrecyAuditReport?
    public private(set) var sandboxScanReport: SandboxScanReport?
    public var probeMarkerInput: String = "ZERO_PERSIST_MARKER_7742"

    public init() {}

    public func applySwitches(using chatViewModel: ChatRoomViewModel) async {
        let cfg = AdversarialConfig(
            snoopEnabled: snoopEnabled,
            mitmKeySubstitutionEnabled: mitmEnabled
        )
        await chatViewModel.sendRelayAdminConfig(cfg)
        lastActionMessage = "已同步本地中继演练开关（窥探：\(snoopEnabled ? "开" : "关")，MITM：\(mitmEnabled ? "开" : "关")）。"
    }

    public func triggerTamperNextFrame(using chatViewModel: ChatRoomViewModel) async {
        let cfg = AdversarialConfig(
            snoopEnabled: snoopEnabled,
            mitmKeySubstitutionEnabled: mitmEnabled,
            tamperNextChatFrame: true
        )
        await chatViewModel.sendRelayAdminConfig(cfg)
        lastActionMessage = "已武装单比特密文篡改（V4）：下一条发出的聊天消息将在中继翻转 1 bit，接收端应触发 AEAD 告警并丢弃。"
    }

    public func triggerReplayLastFrame(using chatViewModel: ChatRoomViewModel) async {
        let cfg = AdversarialConfig(
            snoopEnabled: snoopEnabled,
            mitmKeySubstitutionEnabled: mitmEnabled,
            replayLastChatFrame: true
        )
        await chatViewModel.sendRelayAdminConfig(cfg)
        lastActionMessage = "已触发历史密文重放（V4）：中继将重投上一条合法密文，接收端防重放窗口应立即拦截。"
    }

    public func runForwardSecrecyAudit() {
        do {
            let report = try SymmetricRatchetSession.runForwardSecrecySelfCheck()
            self.forwardSecrecyReport = report
            self.lastActionMessage = report.passed
                ? "V5 前向保密自检通过：泄露第 5 条密钥后破解第 1–4 条历史密文 \(report.decryptedWithLaterKeyCount)/\(report.totalHistoricalMessages)。"
                : "V5 前向保密自检异常！"
        } catch {
            self.lastActionMessage = "V5 自检运行失败：\(error.localizedDescription)"
        }
    }

    public func runSandboxZeroPersistenceScan(using chatViewModel: ChatRoomViewModel) {
        let marker: String
        let trimmed = probeMarkerInput.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            marker = trimmed
        } else if let latest = chatViewModel.messages.last?.text, !latest.isEmpty {
            marker = latest
        } else {
            marker = "ZERO_PERSIST_MARKER_7742"
        }

        let report = SandboxZeroPersistenceScanner.scan(forMarker: marker)
        self.sandboxScanReport = report
        self.lastActionMessage = report.passed
            ? "V6 零落盘扫描通过：扫描 \(report.scannedFileCount) 个文件与 \(report.scannedUserDefaultsKeys) 项偏好设置，明文残留 0 处。"
            : "V6 扫描发现 \(report.markerFoundCount) 处特征词残留！"
    }
}
