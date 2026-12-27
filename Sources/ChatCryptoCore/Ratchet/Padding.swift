import Foundation

public enum FixedLengthPadding {
    public static let buckets: [Int] = [256, 1024, 4096]
    public static let lengthHeaderSize: Int = 2
    public static let maxPlaintextLength: Int = 4096 - lengthHeaderSize

    public static func pad(_ plaintext: Data) throws -> Data {
        guard plaintext.count <= maxPlaintextLength else {
            throw CryptoProtocolError.payloadTooLarge(
                actual: plaintext.count,
                maxAllowed: maxPlaintextLength
            )
        }
        let needed = lengthHeaderSize + plaintext.count
        guard let targetSize = buckets.first(where: { $0 >= needed }) else {
            throw CryptoProtocolError.payloadTooLarge(
                actual: plaintext.count,
                maxAllowed: maxPlaintextLength
            )
        }

        var out = Data()
        out.reserveCapacity(targetSize)
        out.appendBigEndianUInt16(UInt16(plaintext.count))
        out.append(plaintext)
        let padLength = targetSize - needed
        if padLength > 0 {
            out.append(try Zeroize.randomBytes(count: padLength))
        }
        return out
    }

    public static func unpad(_ padded: Data) throws -> Data {
        guard buckets.contains(padded.count), padded.count >= lengthHeaderSize else {
            throw CryptoProtocolError.invalidPadding
        }
        let start = padded.startIndex
        let high = UInt16(padded[start])
        let low = UInt16(padded[padded.index(after: start)])
        let plainLength = Int((high << 8) | low)
        guard lengthHeaderSize + plainLength <= padded.count else {
            throw CryptoProtocolError.invalidPadding
        }
        let bodyStart = padded.index(start, offsetBy: lengthHeaderSize)
        let bodyEnd = padded.index(bodyStart, offsetBy: plainLength)
        return Data(padded[bodyStart..<bodyEnd])
    }
}
