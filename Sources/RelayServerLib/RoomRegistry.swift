import Foundation
import RelayWireContract

public enum RelayServerError: Error, Sendable, Equatable {
    case roomFull
    case alreadyStarted
    case failedToBind(String)
}

public struct ClientHandle: Sendable {
    public let connectionId: UUID
    public let isLoopback: Bool
    private let sendClosure: @Sendable (Data) -> Void

    public init(
        connectionId: UUID,
        isLoopback: Bool,
        send: @escaping @Sendable (Data) -> Void
    ) {
        self.connectionId = connectionId
        self.isLoopback = isLoopback
        self.sendClosure = send
    }

    public func send(_ data: Data) {
        sendClosure(data)
    }
}

public actor RoomRegistry {
    public static let maxPeersPerRoom: Int = 8

    private var rooms: [String: [String: ClientHandle]] = [:]
    private var connectionMembership: [UUID: Set<String>] = [:]

    public init() {}

    public func join(
        roomId: String,
        peerId: String,
        handle: ClientHandle
    ) throws -> (peers: [String], recipients: [ClientHandle]) {
        var members = rooms[roomId, default: [:]]
        if members[peerId] == nil && members.count >= Self.maxPeersPerRoom {
            throw RelayServerError.roomFull
        }
        members[peerId] = handle
        rooms[roomId] = members
        connectionMembership[handle.connectionId, default: []].insert(roomId)

        let peerList = Array(members.keys).sorted()
        return (peerList, Array(members.values))
    }

    public func leave(
        roomId: String,
        peerId: String
    ) -> (peers: [String], recipients: [ClientHandle])? {
        guard var members = rooms[roomId], let removed = members.removeValue(forKey: peerId) else {
            return nil
        }
        connectionMembership[removed.connectionId]?.remove(roomId)
        if members.isEmpty {
            rooms.removeValue(forKey: roomId)
            return ([], [])
        }
        rooms[roomId] = members
        return (Array(members.keys).sorted(), Array(members.values))
    }

    public func disconnect(
        connectionId: UUID
    ) -> [(roomId: String, peers: [String], recipients: [ClientHandle])] {
        guard let joinedRooms = connectionMembership.removeValue(forKey: connectionId) else {
            return []
        }
        var updates: [(roomId: String, peers: [String], recipients: [ClientHandle])] = []
        for roomId in joinedRooms {
            guard var members = rooms[roomId] else { continue }
            let stalePeers = members.filter { $0.value.connectionId == connectionId }.map(\.key)
            guard !stalePeers.isEmpty else { continue }
            for peer in stalePeers {
                members.removeValue(forKey: peer)
            }
            if members.isEmpty {
                rooms.removeValue(forKey: roomId)
                updates.append((roomId, [], []))
            } else {
                rooms[roomId] = members
                updates.append((roomId, Array(members.keys).sorted(), Array(members.values)))
            }
        }
        return updates
    }

    public func targets(
        in roomId: String,
        from fromPeerId: String,
        to toPeerId: String?
    ) -> [ClientHandle] {
        guard let members = rooms[roomId] else { return [] }
        if let targetId = toPeerId {
            if let handle = members[targetId] {
                return [handle]
            }
            return []
        }
        return members.filter { $0.key != fromPeerId }.map(\.value)
    }

    public func loopbackRecipients(in roomId: String) -> [ClientHandle] {
        guard let members = rooms[roomId] else { return [] }
        return members.values.filter(\.isLoopback)
    }

    public func peerCount(in roomId: String) -> Int {
        rooms[roomId]?.count ?? 0
    }
}
