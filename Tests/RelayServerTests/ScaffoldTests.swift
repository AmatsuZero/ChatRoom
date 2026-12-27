import RelayServerLib
import RelayWireContract
import Testing

@Test func relayServerScaffoldVersion() {
    #expect(RelayServerLibModule.wireVersion == 1)
    #expect(RelayWireContractModule.wireVersion == 1)
}
