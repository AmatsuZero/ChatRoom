import Darwin
import Foundation
import Security

public enum Zeroize {
    /// Explicitly overwrites the buffer with zeros using `memset_s` so the compiler
    /// cannot optimize away the wipe, then releases storage.
    public static func clear(_ data: inout Data) {
        data.withUnsafeMutableBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress, !rawBuffer.isEmpty else { return }
            _ = memset_s(baseAddress, rawBuffer.count, 0, rawBuffer.count)
        }
        data.removeAll(keepingCapacity: false)
    }

    public static func randomBytes(count: Int) throws -> Data {
        precondition(count >= 0, "randomBytes count must be non-negative")
        if count == 0 { return Data() }
        var bytes = Data(count: count)
        let status = bytes.withUnsafeMutableBytes { rawBuffer -> OSStatus in
            guard let baseAddress = rawBuffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, baseAddress)
        }
        guard status == errSecSuccess else {
            clear(&bytes)
            throw CryptoProtocolError.randomGenerationFailed
        }
        return bytes
    }

    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }

    public static func hexString(_ data: Data) -> String {
        var result = String()
        result.reserveCapacity(data.count * 2)
        for byte in data {
            let hi = byte >> 4
            let lo = byte & 0x0F
            result.append(hexChar(hi))
            result.append(hexChar(lo))
        }
        return result
    }

    private static func hexChar(_ nibble: UInt8) -> Character {
        switch nibble {
        case 0...9: return Character(UnicodeScalar(48 + nibble))
        default: return Character(UnicodeScalar(87 + nibble))
        }
    }
}
