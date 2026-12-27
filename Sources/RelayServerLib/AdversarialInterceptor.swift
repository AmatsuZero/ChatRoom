import Foundation
import RelayWireContract

/// Injected external MITM rewriter hook so `RelayServerLib` maintains zero dependency
/// on `ChatCryptoCore`.
public typealias MitmFrameRewriter = @Sendable (RelayEnvelope) -> RelayEnvelope

public actor AdversarialInterceptor {
    public static let maxAuditEntries: Int = 200

    private var config: AdversarialConfig
    private var auditLog: [SnoopAuditRecord] = []
    private var lastValidChatByRoom: [String: RelayEnvelope] = [:]
    private var lastValidChatOverall: RelayEnvelope?
    private var mitmRewriter: MitmFrameRewriter?

    public init(initialConfig: AdversarialConfig = AdversarialConfig()) {
        self.config = initialConfig
    }

    public func currentConfig() -> AdversarialConfig {
        config
    }

    public func updateConfig(_ newConfig: AdversarialConfig) {
        config = newConfig
    }

    public func setMitmRewriter(_ rewriter: MitmFrameRewriter?) {
        mitmRewriter = rewriter
    }

    public func auditRecords() -> [SnoopAuditRecord] {
        auditLog
    }

    public func clearAuditRecords() {
        auditLog.removeAll()
    }

    public func consumeReplayFrame(roomId: String?) -> RelayEnvelope? {
        config.replayLastChatFrame = false
        if let roomId, let frame = lastValidChatByRoom[roomId] {
            return frame
        }
        return lastValidChatOverall
    }

    public func inspectAndTransform(
        _ envelope: RelayEnvelope
    ) -> (outbound: RelayEnvelope, snoopRecord: SnoopAuditRecord?) {
        let kind = envelope.frameKind ?? .control
        var record: SnoopAuditRecord?

        if config.snoopEnabled {
            record = buildSnoopRecord(envelope: envelope, kind: kind)
            if let rec = record {
                auditLog.append(rec)
                if auditLog.count > Self.maxAuditEntries {
                    auditLog.removeFirst(auditLog.count - Self.maxAuditEntries)
                }
            }
        }

        var transformed = envelope

        if kind == .handshake, config.mitmKeySubstitutionEnabled {
            if let rewriter = mitmRewriter {
                transformed = rewriter(transformed)
            } else {
                transformed = flipOneBitInPayload(transformed)
            }
        }

        if kind == .chat {
            if config.tamperNextChatFrame {
                config.tamperNextChatFrame = false
                transformed = tamperChatPayload(transformed)
            } else {
                lastValidChatByRoom[envelope.roomId] = envelope
                lastValidChatOverall = envelope
            }
        }

        return (transformed, record)
    }

    private func buildSnoopRecord(envelope: RelayEnvelope, kind: RelayFrameKind) -> SnoopAuditRecord {
        let rawBase64 = envelope.payloadBase64 ?? ""
        let decoded = Data(base64Encoded: rawBase64) ?? Data()
        let preview = rawBase64.count > 48 ? String(rawBase64.prefix(48)) + "..." : rawBase64
        let utf8Preview: String
        if let text = String(data: decoded, encoding: .utf8) {
            // Even when outer frame JSON is UTF-8, inner ciphertext remains opaque Base64.
            let truncated = text.count > 120 ? String(text.prefix(120)) + "..." : text
            utf8Preview = truncated
        } else {
            utf8Preview = "<binary / non-UTF8 opaque ciphertext (\(decoded.count) bytes)>"
        }

        return SnoopAuditRecord(
            tsMs: envelope.tsMs,
            roomId: envelope.roomId,
            fromPeerId: envelope.fromPeerId,
            toPeerId: envelope.toPeerId,
            frameKind: kind,
            payloadByteCount: decoded.count,
            payloadPreviewBase64: preview,
            utf8DecodeAttempt: utf8Preview
        )
    }

    /// Flips 1 bit inside the opaque `ciphertext` JSON field if present (so AEAD verification
    /// fails cleanly without breaking outer JSON framing), or flips 1 bit in raw bytes otherwise.
    private func tamperChatPayload(_ envelope: RelayEnvelope) -> RelayEnvelope {
        guard let b64 = envelope.payloadBase64, let raw = Data(base64Encoded: b64), !raw.isEmpty else {
            return envelope
        }
        if
            var json = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
            let cipherB64 = json["ciphertext"] as? String,
            var cipherBytes = Data(base64Encoded: cipherB64),
            !cipherBytes.isEmpty
        {
            cipherBytes[cipherBytes.count / 2] ^= 0x01
            json["ciphertext"] = cipherBytes.base64EncodedString()
            if let reencoded = try? JSONSerialization.data(withJSONObject: json) {
                return replacingPayload(envelope, newPayload: reencoded)
            }
        }
        return flipOneBitInPayload(envelope)
    }

    private func flipOneBitInPayload(_ envelope: RelayEnvelope) -> RelayEnvelope {
        guard let b64 = envelope.payloadBase64, var raw = Data(base64Encoded: b64), !raw.isEmpty else {
            return envelope
        }
        raw[raw.count / 2] ^= 0x01
        return replacingPayload(envelope, newPayload: raw)
    }

    private func replacingPayload(_ envelope: RelayEnvelope, newPayload: Data) -> RelayEnvelope {
        RelayEnvelope(
            v: envelope.v,
            type: envelope.type,
            roomId: envelope.roomId,
            fromPeerId: envelope.fromPeerId,
            toPeerId: envelope.toPeerId,
            frameKind: envelope.frameKind,
            payloadBase64: newPayload.base64EncodedString(),
            tsMs: envelope.tsMs,
            peers: envelope.peers,
            errorCode: envelope.errorCode
        )
    }
}
