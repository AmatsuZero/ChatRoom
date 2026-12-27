import Foundation
import RelayWireContract

public enum PeerRouteKind: String, Codable, Sendable, Equatable {
    case lanDirect
    case relayFallback
}

public struct TransportFrame: Sendable, Equatable {
    public let roomId: String
    public let fromPeerId: String
    public let toPeerId: String?
    public let kind: RelayFrameKind
    public let payload: Data
    public let timestampMs: Int64

    public init(
        roomId: String,
        fromPeerId: String,
        toPeerId: String?,
        kind: RelayFrameKind,
        payload: Data,
        timestampMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) {
        self.roomId = roomId
        self.fromPeerId = fromPeerId
        self.toPeerId = toPeerId
        self.kind = kind
        self.payload = payload
        self.timestampMs = timestampMs
    }
}

public enum TransportEvent: Sendable, Equatable {
    case connected(PeerRouteKind)
    case disconnected(PeerRouteKind, reason: String)
    case peersUpdated([String])
    case routeChanged(peerId: String, route: PeerRouteKind)
    case frameReceived(TransportFrame)
    case snoopObserved(SnoopAuditRecord)
    case serverError(String)
}

public protocol TransportAdapter: Sendable {
    var events: AsyncStream<TransportEvent> { get }
    func start(roomId: String, localPeerId: String) async throws
    func stop() async
    func send(_ frame: TransportFrame) async throws
    func sendAdminConfig(_ config: AdversarialConfig) async throws
}

public extension TransportAdapter {
    func sendAdminConfig(_ config: AdversarialConfig) async throws {
        throw TransportError.noAvailableRoute
    }
}
