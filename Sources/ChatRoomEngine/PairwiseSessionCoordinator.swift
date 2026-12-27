import ChatCryptoCore
import ChatTransport
import Foundation

internal struct PairwiseSessionCoordinator: Sendable {
    struct PeerRecord: Sendable {
        let peerId: String
        var displayName: String?
        var route: PeerRouteKind = .relayFallback
        var pendingInitiator: HandshakeInitiator?
        var ratchetSession: SymmetricRatchetSession?
        var remoteIdentityPublicKey: IdentityPublicKey?
        var safetyNumber: SafetyNumber?
        var trustState: PeerTrustState = .unverified(fingerprint: "")
        var handshakeInitiated: Bool = false

        var isBlockedKeyChanged: Bool {
            if case .keyChanged = trustState { return true }
            return false
        }

        var isReadyForMessaging: Bool {
            ratchetSession != nil && !(ratchetSession?.isDestroyed ?? true) && !isBlockedKeyChanged
        }

        func toSummary() -> PeerSessionSummary {
            PeerSessionSummary(
                peerId: peerId,
                displayName: displayName,
                route: route,
                handshakeReady: isReadyForMessaging,
                trustState: trustState,
                safetyNumber: safetyNumber?.grouped,
                safetyNumberQRPayload: safetyNumber?.qrPayload
            )
        }
    }

    enum HandshakeOutcome: Sendable {
        case ignored
        case established(summary: PeerSessionSummary, outboundResponseBytes: Data?)
        case blockedKeyChanged(summary: PeerSessionSummary, expected: String, observed: String)
        case invalidSignature
    }

    enum DecryptOutcome: Sendable {
        case plaintext(Data, PayloadType)
        case blockedKeyChanged(expected: String, observed: String)
        case replayed(sequence: UInt64)
        case tamperedOrInvalid
    }

    private var records: [String: PeerRecord] = [:]

    mutating func syncPeers(
        remotePeerIds: Set<String>,
        localIdentity: IdentityKeyPair,
        roomId: String
    ) throws -> (
        removed: [String],
        outboundInits: [(toPeerId: String, payload: Data)],
        updatedSummaries: [PeerSessionSummary]
    ) {
        let existing = Set(records.keys)
        let departed = Array(existing.subtracting(remotePeerIds)).sorted()
        for peerId in departed {
            removePeer(peerId)
        }

        var outboundInits: [(toPeerId: String, payload: Data)] = []
        var updated: [PeerSessionSummary] = []

        for peerId in remotePeerIds.sorted() {
            if records[peerId] == nil {
                var record = PeerRecord(peerId: peerId)
                // Deterministic role arbitration: lower PeerID initiates handshake.
                if localIdentity.peerId < peerId {
                    let initiator = try HandshakeInitiator(roomId: roomId, localIdentity: localIdentity)
                    let wire = try HandshakeWireEnvelope.initMessage(initiator.initMessage).encodeJSON()
                    record.pendingInitiator = initiator
                    record.handshakeInitiated = true
                    outboundInits.append((peerId, wire))
                }
                records[peerId] = record
                updated.append(record.toSummary())
            }
        }

        return (departed, outboundInits, updated)
    }

    mutating func updateRoute(peerId: String, route: PeerRouteKind) -> PeerSessionSummary? {
        guard var record = records[peerId] else { return nil }
        guard record.route != route else { return nil }
        record.route = route
        records[peerId] = record
        return record.toSummary()
    }

    mutating func updateDisplayName(peerId: String, displayName: String) -> PeerSessionSummary? {
        guard var record = records[peerId] else { return nil }
        record.displayName = displayName
        records[peerId] = record
        return record.toSummary()
    }

    mutating func handleHandshakeFrame(
        fromPeerId: String,
        payload: Data,
        roomId: String,
        localIdentity: IdentityKeyPair,
        trustStore: any TrustStore,
        profile: String
    ) -> HandshakeOutcome {
        guard let wire = try? HandshakeWireEnvelope.decodeJSON(payload) else {
            return .invalidSignature
        }

        var record = records[fromPeerId] ?? PeerRecord(peerId: fromPeerId)

        switch wire {
        case .initMessage(let initMsg):
            // Validate trust against room peer handle BEFORE finalizing session.
            let trust: PeerTrustState
            do {
                trust = try trustStore.trustState(
                    for: fromPeerId,
                    observedPublicKey: initMsg.senderIdentityPublicKey,
                    profile: profile
                )
            } catch {
                return .invalidSignature
            }

            if case .keyChanged(let expected, let observed) = trust {
                // Verify signature first so a forged garbage packet doesn't spoof key change alerts.
                guard initMsg.senderPeerId == initMsg.senderIdentityPublicKey.peerId,
                      initMsg.senderIdentityPublicKey.verifyHybridSignature(
                        initMsg.signature,
                        for: initMsg.canonicalUnsignedBytes(),
                        domain: HandshakeInit.signatureDomain
                      )
                else {
                    return .invalidSignature
                }

                record.ratchetSession?.destroy()
                record.ratchetSession = nil
                record.pendingInitiator = nil
                record.remoteIdentityPublicKey = initMsg.senderIdentityPublicKey
                record.safetyNumber = SafetyNumber.compute(
                    local: localIdentity.publicKey,
                    remote: initMsg.senderIdentityPublicKey
                )
                record.trustState = trust
                records[fromPeerId] = record
                return .blockedKeyChanged(summary: record.toSummary(), expected: expected, observed: observed)
            }

            do {
                let (response, established) = try HandshakeResponder.respond(
                    to: initMsg,
                    expectedRoomId: roomId,
                    localIdentity: localIdentity,
                    trustStore: nil,
                    profile: profile
                )
                let responseBytes = try HandshakeWireEnvelope.responseMessage(response).encodeJSON()
                record.ratchetSession?.destroy()
                record.ratchetSession = established.ratchetSession
                record.pendingInitiator = nil
                record.remoteIdentityPublicKey = established.remoteIdentityPublicKey
                record.safetyNumber = established.safetyNumber
                record.trustState = trust
                records[fromPeerId] = record
                return .established(summary: record.toSummary(), outboundResponseBytes: responseBytes)
            } catch {
                return .invalidSignature
            }

        case .responseMessage(let respMsg):
            guard let initiator = record.pendingInitiator else {
                return .ignored
            }

            let trust: PeerTrustState
            do {
                trust = try trustStore.trustState(
                    for: fromPeerId,
                    observedPublicKey: respMsg.senderIdentityPublicKey,
                    profile: profile
                )
            } catch {
                return .invalidSignature
            }

            if case .keyChanged(let expected, let observed) = trust {
                guard respMsg.senderPeerId == respMsg.senderIdentityPublicKey.peerId,
                      respMsg.senderIdentityPublicKey.verifyHybridSignature(
                        respMsg.signature,
                        for: respMsg.canonicalUnsignedBytes(),
                        domain: HandshakeResponse.signatureDomain
                      )
                else {
                    return .invalidSignature
                }

                record.ratchetSession?.destroy()
                record.ratchetSession = nil
                record.pendingInitiator = nil
                record.remoteIdentityPublicKey = respMsg.senderIdentityPublicKey
                record.safetyNumber = SafetyNumber.compute(
                    local: localIdentity.publicKey,
                    remote: respMsg.senderIdentityPublicKey
                )
                record.trustState = trust
                records[fromPeerId] = record
                return .blockedKeyChanged(summary: record.toSummary(), expected: expected, observed: observed)
            }

            do {
                let established = try initiator.complete(
                    with: respMsg,
                    trustStore: nil,
                    profile: profile
                )
                record.ratchetSession?.destroy()
                record.ratchetSession = established.ratchetSession
                record.pendingInitiator = nil
                record.remoteIdentityPublicKey = established.remoteIdentityPublicKey
                record.safetyNumber = established.safetyNumber
                record.trustState = trust
                records[fromPeerId] = record
                return .established(summary: record.toSummary(), outboundResponseBytes: nil)
            } catch {
                return .invalidSignature
            }
        }
    }

    mutating func verifyPeer(
        _ peerId: String,
        trustStore: any TrustStore,
        profile: String
    ) throws -> PeerSessionSummary {
        guard var record = records[peerId] else {
            throw ChatEngineError.peerNotFound(peerId)
        }
        guard let remoteKey = record.remoteIdentityPublicKey else {
            throw ChatEngineError.peerNotReady(peerId)
        }
        try trustStore.pinVerifiedPeer(peerId, publicKey: remoteKey, profile: profile)
        record.trustState = try trustStore.trustState(for: peerId, observedPublicKey: remoteKey, profile: profile)
        records[peerId] = record
        return record.toSummary()
    }

    mutating func acceptChangedKeyAndReverify(
        _ peerId: String,
        roomId: String,
        localIdentity: IdentityKeyPair,
        trustStore: any TrustStore,
        profile: String
    ) throws -> (summary: PeerSessionSummary, rehandshakeInitBytes: Data?) {
        guard var record = records[peerId] else {
            throw ChatEngineError.peerNotFound(peerId)
        }
        guard case .keyChanged = record.trustState, let observedKey = record.remoteIdentityPublicKey else {
            throw ChatEngineError.peerKeyNotChanged(peerId)
        }

        try trustStore.pinVerifiedPeer(peerId, publicKey: observedKey, profile: profile)
        record.trustState = try trustStore.trustState(for: peerId, observedPublicKey: observedKey, profile: profile)

        // Proactively initiate a clean re-handshake with the newly pinned identity.
        let initiator = try HandshakeInitiator(roomId: roomId, localIdentity: localIdentity)
        let wire = try HandshakeWireEnvelope.initMessage(initiator.initMessage).encodeJSON()
        record.pendingInitiator = initiator
        record.handshakeInitiated = true
        records[peerId] = record
        return (record.toSummary(), wire)
    }

    mutating func encryptForReadyPeers(
        payload: Data,
        payloadType: PayloadType
    ) throws -> (packets: [(toPeerId: String, wireBytes: Data)], blockedPeerIds: [String]) {
        var packets: [(toPeerId: String, wireBytes: Data)] = []
        var blocked: [String] = []

        for peerId in records.keys.sorted() {
            guard var record = records[peerId] else { continue }
            if record.isBlockedKeyChanged {
                blocked.append(peerId)
                continue
            }
            guard var session = record.ratchetSession, !session.isDestroyed else {
                continue
            }
            let encryptedFrame = try session.encrypt(payload, payloadType: payloadType)
            let wireBytes = try encryptedFrame.encoded()
            record.ratchetSession = session
            records[peerId] = record
            packets.append((peerId, wireBytes))
        }

        return (packets, blocked)
    }

    mutating func encryptForSinglePeer(
        peerId: String,
        payload: Data,
        payloadType: PayloadType
    ) throws -> Data? {
        guard var record = records[peerId], !record.isBlockedKeyChanged,
              var session = record.ratchetSession, !session.isDestroyed
        else {
            return nil
        }
        let encryptedFrame = try session.encrypt(payload, payloadType: payloadType)
        let wireBytes = try encryptedFrame.encoded()
        record.ratchetSession = session
        records[peerId] = record
        return wireBytes
    }

    mutating func decryptChatFrame(fromPeerId: String, wireBytes: Data) -> DecryptOutcome {
        guard var record = records[fromPeerId] else {
            return .tamperedOrInvalid
        }
        if case .keyChanged(let expected, let observed) = record.trustState {
            return .blockedKeyChanged(expected: expected, observed: observed)
        }
        guard var session = record.ratchetSession, !session.isDestroyed else {
            return .tamperedOrInvalid
        }
        guard let frame = try? EncryptedMessageFrame.decode(from: wireBytes) else {
            return .tamperedOrInvalid
        }

        do {
            let plaintext = try session.decrypt(frame)
            record.ratchetSession = session
            records[fromPeerId] = record
            return .plaintext(plaintext, frame.payloadType)
        } catch let error as CryptoProtocolError {
            record.ratchetSession = session
            records[fromPeerId] = record
            switch error {
            case .replayedSequence(let seq):
                return .replayed(sequence: seq)
            default:
                return .tamperedOrInvalid
            }
        } catch {
            return .tamperedOrInvalid
        }
    }

    mutating func removePeer(_ peerId: String) {
        if var record = records.removeValue(forKey: peerId) {
            record.ratchetSession?.destroy()
            record.ratchetSession = nil
            record.pendingInitiator = nil
        }
    }

    mutating func destroyAll() {
        for peerId in Array(records.keys) {
            removePeer(peerId)
        }
    }

    func allSummaries() -> [PeerSessionSummary] {
        records.values
            .sorted { $0.peerId < $1.peerId }
            .map { $0.toSummary() }
    }
}
