import Foundation
import RelayServerLib

private func parseArgs(_ args: [String]) -> RelayServerConfig? {
    var host = "127.0.0.1"
    var port: UInt16 = 8765
    var enableSecurityLab = false
    var snoopLog = false

    var i = 1
    while i < args.count {
        switch args[i] {
        case "--host":
            if i + 1 < args.count {
                host = args[i + 1]
                i += 2
            } else {
                return nil
            }
        case "--port":
            if i + 1 < args.count, let parsed = UInt16(args[i + 1]) {
                port = parsed
                i += 2
            } else {
                return nil
            }
        case "--enable-security-lab":
            enableSecurityLab = true
            i += 1
        case "--snoop-log":
            snoopLog = true
            i += 1
        case "--help", "-h":
            print(
                """
                Usage: relay-server [--host 127.0.0.1] [--port 8765] [--snoop-log] [--enable-security-lab]
                  --host                 Bind host label (default: 127.0.0.1)
                  --port                 TCP port (default: 8765; 0 = ephemeral)
                  --snoop-log            Log opaque relayed metadata & ciphertext previews to stdout (V2 demo)
                  --enable-security-lab  Allow loopback-only admin_config controls for Security Lab demos
                """
            )
            exit(0)
        default:
            fputs("Unknown argument: \(args[i])\n", stderr)
            return nil
        }
    }

    return RelayServerConfig(
        host: host,
        port: port,
        enableSecurityLab: enableSecurityLab,
        snoopLogToStdout: snoopLog
    )
}

guard let config = parseArgs(CommandLine.arguments) else {
    fputs("Invalid arguments. Run with --help.\n", stderr)
    exit(1)
}

let server = RelayServer(config: config)
do {
    let boundPort = try await server.start()
    print(
        "Zero-Trust RelayServer listening on ws://\(config.host):\(boundPort) "
        + "(securityLab=\(config.enableSecurityLab), snoopLog=\(config.snoopLogToStdout))"
    )
    fflush(stdout)
    // Keep alive until terminated by SIGINT/SIGTERM.
    try await Task.sleep(for: .seconds(86_400 * 365))
} catch {
    fputs("RelayServer failed: \(error)\n", stderr)
    exit(1)
}
