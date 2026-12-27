import ChatCryptoCore
import ChatTransport
import Foundation

public enum ChatRoomEngineModule: Sendable {
    public static let protocolVersion: UInt8 = ChatCryptoCoreModule.protocolVersion
    public static let wireVersion: Int = ChatTransportModule.wireVersion
}
