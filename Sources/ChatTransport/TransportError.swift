import Foundation

public enum TransportError: Error, Sendable, Equatable, CustomStringConvertible {
    case notStarted
    case noAvailableRoute
    case frameTooLarge(actual: Int, maxAllowed: Int)
    case connectionFailed(String)
    case invalidFrame(String)
    case sendFailed(String)

    public var description: String {
        switch self {
        case .notStarted:
            return "Transport adapter has not been started"
        case .noAvailableRoute:
            return "No active direct or relay route available"
        case .frameTooLarge(let actual, let maxAllowed):
            return "Transport frame too large: \(actual) bytes (max \(maxAllowed))"
        case .connectionFailed(let detail):
            return "Transport connection failed: \(detail)"
        case .invalidFrame(let detail):
            return "Invalid transport frame: \(detail)"
        case .sendFailed(let detail):
            return "Failed to send transport frame: \(detail)"
        }
    }
}
