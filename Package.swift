// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "ChatRoom",
    platforms: [
        .macOS(.v26),
        .iOS(.v26)
    ],
    products: [
        .library(name: "ChatCryptoCore", targets: ["ChatCryptoCore"]),
        .library(name: "RelayWireContract", targets: ["RelayWireContract"]),
        .library(name: "RelayServerLib", targets: ["RelayServerLib"]),
        .library(name: "ChatTransport", targets: ["ChatTransport"]),
        .library(name: "ChatRoomEngine", targets: ["ChatRoomEngine"]),
        .executable(name: "relay-server", targets: ["RelayServerCLI"]),
        .executable(name: "security-drill", targets: ["SecurityDrillCLI"])
    ],
    targets: [
        // Module: crypto-protocol (zero internal dependencies, zero UI/network)
        .target(
            name: "ChatCryptoCore",
            dependencies: []
        ),

        // Module: relay-server — wire envelope contract only (zero crypto)
        .target(
            name: "RelayWireContract",
            dependencies: []
        ),

        // Module: relay-server — zero-trust server library (MUST NOT depend on ChatCryptoCore)
        .target(
            name: "RelayServerLib",
            dependencies: ["RelayWireContract"]
        ),

        // Module: relay-server — standalone executable (MUST NOT depend on ChatCryptoCore)
        .executableTarget(
            name: "RelayServerCLI",
            dependencies: ["RelayServerLib", "RelayWireContract"]
        ),

        // Module: p2p-transport — opaque frame transport (MUST NOT depend on ChatCryptoCore)
        .target(
            name: "ChatTransport",
            dependencies: ["RelayWireContract"]
        ),

        // Module: chat-engine — headless multi-frontend SDK (zero UI frameworks)
        .target(
            name: "ChatRoomEngine",
            dependencies: ["ChatCryptoCore", "ChatTransport", "RelayWireContract"]
        ),

        // Module: chat-engine — executable replayable security drill runner
        .executableTarget(
            name: "SecurityDrillCLI",
            dependencies: [
                "ChatRoomEngine",
                "ChatCryptoCore",
                "ChatTransport",
                "RelayServerLib",
                "RelayWireContract"
            ]
        ),

        // Tests
        .testTarget(
            name: "ChatCryptoCoreTests",
            dependencies: ["ChatCryptoCore"]
        ),
        .testTarget(
            name: "RelayServerTests",
            dependencies: ["RelayServerLib", "RelayWireContract"]
        ),
        .testTarget(
            name: "ChatTransportTests",
            dependencies: ["ChatTransport", "RelayServerLib", "RelayWireContract"]
        ),
        .testTarget(
            name: "ChatRoomEngineTests",
            dependencies: [
                "ChatRoomEngine",
                "ChatCryptoCore",
                "ChatTransport",
                "RelayServerLib",
                "RelayWireContract"
            ]
        )
    ]
)
