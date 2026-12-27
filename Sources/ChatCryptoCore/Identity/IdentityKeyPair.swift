import CryptoKit
import Foundation

public struct HybridSignature: Codable, Sendable, Equatable {
    public let ed25519: Data
    public let mldsa65: Data

    public init(ed25519: Data, mldsa65: Data) {
        self.ed25519 = ed25519
        self.mldsa65 = mldsa65
    }
}

public struct IdentityPublicKey: Codable, Sendable, Equatable, Hashable {
    public let ed25519Raw: Data
    public let mldsa65Raw: Data

    public init(ed25519Raw: Data, mldsa65Raw: Data) throws {
        // Validate both public keys eagerly against CryptoKit.
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: ed25519Raw)
        _ = try MLDSA65.PublicKey(rawRepresentation: mldsa65Raw)
        self.ed25519Raw = ed25519Raw
        self.mldsa65Raw = mldsa65Raw
    }

    public var canonicalBundle: Data {
        var out = Data()
        out.appendBigEndianUInt32(UInt32(ed25519Raw.count))
        out.append(ed25519Raw)
        out.appendBigEndianUInt32(UInt32(mldsa65Raw.count))
        out.append(mldsa65Raw)
        return out
    }

    /// 32-character lowercase hex identifier (first 16 bytes of domain-separated SHA-256).
    public var peerId: String {
        var input = Data("ChatRoom-v1-peerid".utf8)
        input.append(ed25519Raw)
        input.append(mldsa65Raw)
        let digest = Data(SHA256.hash(data: input))
        return Zeroize.hexString(digest.prefix(16))
    }

    /// Full 64-character lowercase SHA-256 hex fingerprint of the canonical public key bundle.
    public var fingerprint: String {
        let digest = Data(SHA256.hash(data: canonicalBundle))
        return Zeroize.hexString(digest)
    }

    /// Both Ed25519 and ML-DSA-65 signatures MUST verify for the hybrid check to succeed.
    public func verifyHybridSignature(
        _ signature: HybridSignature,
        for message: Data,
        domain: String
    ) -> Bool {
        guard
            let edPub = try? Curve25519.Signing.PublicKey(rawRepresentation: ed25519Raw),
            let pqPub = try? MLDSA65.PublicKey(rawRepresentation: mldsa65Raw)
        else {
            return false
        }
        var signedData = Data(domain.utf8)
        signedData.append(message)

        let edValid = edPub.isValidSignature(signature.ed25519, for: signedData)
        let pqValid = pqPub.isValidSignature(signature.mldsa65, for: signedData)
        return edValid && pqValid
    }
}

public struct IdentityKeyPair: Sendable {
    public let ed25519PrivateKey: Curve25519.Signing.PrivateKey
    public let mldsa65PrivateKey: MLDSA65.PrivateKey
    public let publicKey: IdentityPublicKey

    public var peerId: String { publicKey.peerId }
    public var fingerprint: String { publicKey.fingerprint }

    public init(
        ed25519PrivateKey: Curve25519.Signing.PrivateKey,
        mldsa65PrivateKey: MLDSA65.PrivateKey
    ) throws {
        self.ed25519PrivateKey = ed25519PrivateKey
        self.mldsa65PrivateKey = mldsa65PrivateKey
        self.publicKey = try IdentityPublicKey(
            ed25519Raw: ed25519PrivateKey.publicKey.rawRepresentation,
            mldsa65Raw: mldsa65PrivateKey.publicKey.rawRepresentation
        )
    }

    public static func generate() throws -> IdentityKeyPair {
        let ed = Curve25519.Signing.PrivateKey()
        let pq = try MLDSA65.PrivateKey()
        return try IdentityKeyPair(ed25519PrivateKey: ed, mldsa65PrivateKey: pq)
    }

    public func signHybrid(_ message: Data, domain: String) throws -> HybridSignature {
        var signedData = Data(domain.utf8)
        signedData.append(message)
        let edSig = try ed25519PrivateKey.signature(for: signedData)
        let pqSig = try mldsa65PrivateKey.signature(for: signedData)
        return HybridSignature(ed25519: edSig, mldsa65: pqSig)
    }

    private struct SerializedSecret: Codable {
        let v: UInt8
        let ed25519Raw: Data
        let mldsa65Seed: Data
    }

    public func serializedSecretRepresentation() throws -> Data {
        let payload = SerializedSecret(
            v: ChatCryptoCoreModule.protocolVersion,
            ed25519Raw: ed25519PrivateKey.rawRepresentation,
            mldsa65Seed: mldsa65PrivateKey.seedRepresentation
        )
        return try JSONEncoder().encode(payload)
    }

    public init(serializedSecretRepresentation data: Data) throws {
        let payload: SerializedSecret
        do {
            payload = try JSONDecoder().decode(SerializedSecret.self, from: data)
        } catch {
            throw CryptoProtocolError.invalidKeyMaterial("Failed to decode serialized identity secret")
        }
        guard payload.v == ChatCryptoCoreModule.protocolVersion else {
            throw CryptoProtocolError.unsupportedProtocolVersion(payload.v)
        }
        let ed = try Curve25519.Signing.PrivateKey(rawRepresentation: payload.ed25519Raw)
        let pq = try MLDSA65.PrivateKey(seedRepresentation: payload.mldsa65Seed, publicKey: nil)
        try self.init(ed25519PrivateKey: ed, mldsa65PrivateKey: pq)
    }
}

extension Data {
    mutating func appendBigEndianUInt32(_ value: UInt32) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }

    mutating func appendBigEndianUInt64(_ value: UInt64) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }

    mutating func appendBigEndianUInt16(_ value: UInt16) {
        var big = value.bigEndian
        Swift.withUnsafeBytes(of: &big) { append(contentsOf: $0) }
    }

    mutating func appendLengthPrefixed(_ bytes: Data) {
        appendBigEndianUInt32(UInt32(bytes.count))
        append(bytes)
    }
}
