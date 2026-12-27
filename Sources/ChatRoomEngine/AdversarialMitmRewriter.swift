import ChatCryptoCore
import Foundation
import RelayWireContract

/// Opt-in active MITM handshake rewriter for Security Lab, `security-drill`, and V3 tests.
/// Injected into `RelayServer.setMitmRewriter(...)` from outside `RelayServerLib` so the relay
/// server itself maintains zero dependency on `ChatCryptoCore`.
public final class AdversarialMitmRewriter: @unchecked Sendable {
    private let lock = NSLock()
    public let attackerIdentity: IdentityKeyPair

    private struct PendingPair {
        let responseToInitiator: HandshakeResponse
        let initiatorToResponder: HandshakeInitiator
        var sessionWithInitiator: SymmetricRatchetSession
        var sessionWithResponder: SymmetricRatchetSession?
    }

    private var pairs: [String: PendingPair] = [:]
    private var dualCompromiseCount: Int = 0

    public init() throws {
        self.attackerIdentity = try IdentityKeyPair.generate()
    }

    public var completedDualMitmHandshakes: Int {
        lock.lock()
        defer { lock.unlock() }
        return dualCompromiseCount
    }

    public func makeRewriterClosure() -> @Sendable (RelayEnvelope) -> RelayEnvelope {
        { [weak self] envelope in
            guard let self else { return envelope }
            return self.rewrite(envelope)
        }
    }

    private func rewrite(_ envelope: RelayEnvelope) -> RelayEnvelope {
        guard
            envelope.type == .relayFrame,
            envelope.frameKind == .handshake,
            let toPeerId = envelope.toPeerId,
            let b64 = envelope.payloadBase64,
            let raw = Data(base64Encoded: b64),
            let wire = try? HandshakeWireEnvelope.decodeJSON(raw)
        else {
            return envelope
        }

        switch wire {
        case .initMessage(let initFromA):
            guard
                let (respEtoA, estA) = try? HandshakeResponder.respond(
                    to: initFromA,
                    expectedRoomId: envelope.roomId,
                    localIdentity: attackerIdentity
                ),
                let initEtoB = try? HandshakeInitiator(
                    roomId: envelope.roomId,
                    localIdentity: attackerIdentity
                ),
                let forgedInitBytes = try? HandshakeWireEnvelope.initMessage(initEtoB.initMessage).encodeJSON()
            else {
                return envelope
            }

            let returnKey = "\(envelope.roomId)|\(toPeerId)|\(envelope.fromPeerId)"
            lock.lock()
            pairs[returnKey] = PendingPair(
                responseToInitiator: respEtoA,
                initiatorToResponder: initEtoB,
                sessionWithInitiator: estA.ratchetSession,
                sessionWithResponder: nil
            )
            lock.unlock()

            return replacingPayload(envelope, payload: forgedInitBytes)

        case .responseMessage(let respFromB):
            let key = "\(envelope.roomId)|\(envelope.fromPeerId)|\(toPeerId)"
            lock.lock()
            guard var pair = pairs[key] else {
                lock.unlock()
                return envelope
            }
            lock.unlock()

            guard
                let estB = try? pair.initiatorToResponder.complete(with: respFromB),
                let forgedRespBytes = try? HandshakeWireEnvelope.responseMessage(pair.responseToInitiator).encodeJSON()
            else {
                return envelope
            }

            pair.sessionWithResponder = estB.ratchetSession
            lock.lock()
            pairs[key] = pair
            dualCompromiseCount += 1
            lock.unlock()

            return replacingPayload(envelope, payload: forgedRespBytes)
        }
    }

    private func replacingPayload(_ envelope: RelayEnvelope, payload: Data) -> RelayEnvelope {
        RelayEnvelope(
            v: envelope.v,
            type: envelope.type,
            roomId: envelope.roomId,
            fromPeerId: envelope.fromPeerId,
            toPeerId: envelope.toPeerId,
            frameKind: envelope.frameKind,
            payloadBase64: payload.base64EncodedString(),
            tsMs: envelope.tsMs
        )
    }
}
