import Foundation

/// Memory-only ephemeral message buffer. Never writes to disk, SQLite, or UserDefaults.
public struct EphemeralMessageStore: Sendable {
    private var messages: [ChatMessage] = []
    public let maxStoredMessages: Int

    public init(maxStoredMessages: Int = 500) {
        self.maxStoredMessages = maxStoredMessages
    }

    public mutating func append(_ message: ChatMessage) {
        messages.append(message)
        if messages.count > maxStoredMessages {
            messages.removeFirst(messages.count - maxStoredMessages)
        }
    }

    public func snapshot(now: Date = Date()) -> [ChatMessage] {
        messages.filter { msg in
            guard let expiresAt = msg.expiresAt else { return true }
            return expiresAt > now
        }
    }

    @discardableResult
    public mutating func purgeExpired(now: Date = Date()) -> Int {
        let before = messages.count
        messages.removeAll { msg in
            guard let expiresAt = msg.expiresAt else { return false }
            return expiresAt <= now
        }
        return before - messages.count
    }

    public mutating func wipeAll() {
        messages.removeAll(keepingCapacity: false)
    }

    public var count: Int {
        messages.count
    }
}
