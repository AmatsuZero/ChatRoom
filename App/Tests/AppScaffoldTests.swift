import ChatRoomApp
import Testing

@Test func appBundleLoadsViewModel() async {
    let vm = await MainActor.run { ChatRoomViewModel(profile: "scaffold") }
    let profile = await MainActor.run { vm.profile }
    #expect(profile == "scaffold")
}
