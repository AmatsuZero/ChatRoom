import CryptoKit
import Foundation

public struct SafetyNumber: Codable, Sendable, Equatable, Hashable {
    public let digits: String
    public let grouped: String
    public let qrPayload: String

    /// Computes a deterministic 60-digit safety number (12 groups of 5 digits)
    /// independent of parameter ordering, so both peers always see identical digits
    /// unless a MITM substituted either public key.
    public static func compute(
        local: IdentityPublicKey,
        remote: IdentityPublicKey
    ) -> SafetyNumber {
        let a = local.canonicalBundle
        let b = remote.canonicalBundle
        let (first, second) = a.lexicographicallyPrecedes(b) ? (a, b) : (b, a)

        var groups: [String] = []
        groups.reserveCapacity(12)
        for index: UInt32 in 0..<12 {
            var input = Data("ChatRoom-v1-safety".utf8)
            input.append(first)
            input.append(second)
            input.appendBigEndianUInt32(index)
            let digest = Data(SHA256.hash(data: input))
            let chunk: UInt32 =
                (UInt32(digest[0]) << 24)
                | (UInt32(digest[1]) << 16)
                | (UInt32(digest[2]) << 8)
                | UInt32(digest[3])
            let fiveDigits = chunk % 100_000
            groups.append(String(format: "%05u", fiveDigits))
        }

        let digits = groups.joined()
        let grouped = groups.joined(separator: " ")
        let qrPayload = "chatroom:v1:sn:\(digits)"
        return SafetyNumber(digits: digits, grouped: grouped, qrPayload: qrPayload)
    }
}
