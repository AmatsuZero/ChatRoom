import ChatRoomEngine
import Foundation
import Testing

@Test func chatRoomEngineScaffoldVersions() {
    #expect(ChatRoomEngineModule.protocolVersion == 1)
    #expect(ChatRoomEngineModule.wireVersion == 1)
}
