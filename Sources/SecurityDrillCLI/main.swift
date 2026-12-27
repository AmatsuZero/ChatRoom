import Foundation

struct DrillCLIOptions {
    var scenarioArg: String = "all"
    var jsonOutput: Bool = false
    var showHelp: Bool = false

    static func parse(_ args: [String]) -> DrillCLIOptions {
        var opts = DrillCLIOptions()
        var i = 1
        while i < args.count {
            switch args[i] {
            case "--scenario", "-s":
                if i + 1 < args.count {
                    opts.scenarioArg = args[i + 1]
                    i += 1
                }
            case "--json":
                opts.jsonOutput = true
            case "--help", "-h":
                opts.showHelp = true
            default:
                break
            }
            i += 1
        }
        return opts
    }
}

private func printHelp() {
    let valid = DrillScenarioName.allCases.map(\.rawValue).joined(separator: " | ")
    print("""
    ChatRoom Executable Security Boundary Drill (`security-drill`)

    Usage:
      swift run security-drill --scenario <all | \(valid)> [--json]

    Options:
      --scenario, -s <name>  Select a single scenario or `all` (default: all)
      --json                 Emit machine-readable JSON report array
      --help, -h             Show this help
    """)
}

let options = DrillCLIOptions.parse(CommandLine.arguments)
if options.showHelp {
    printHelp()
    exit(0)
}

let scenariosToRun: [DrillScenarioName]
if options.scenarioArg == "all" {
    scenariosToRun = DrillScenarioName.allCases
} else if let single = DrillScenarioName(rawValue: options.scenarioArg) {
    scenariosToRun = [single]
} else {
    fputs("Unknown scenario '\(options.scenarioArg)'. Use --help to list valid scenarios.\n", stderr)
    exit(2)
}

var reports: [DrillScenarioReport] = []
for scenario in scenariosToRun {
    let report = await DrillRunner.run(scenario)
    reports.append(report)
}

let allPassed = reports.allSatisfy(\.passed)

if options.jsonOutput {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    if let data = try? encoder.encode(reports), let text = String(data: data, encoding: .utf8) {
        print(text)
    }
} else {
    print("============================================================")
    print("  ChatRoom Verifiable Security Boundary Drill (V1–V5)")
    print("============================================================")
    for report in reports {
        let badge = report.passed ? "[PASS]" : "[FAIL]"
        print("\n\(badge) [\(report.boundaryId)] \(report.scenario) — \(report.title) (\(report.durationMs) ms)")
        for line in report.evidence {
            print("  • \(line)")
        }
        print("  ! 诚实边界说明：\(report.honestLimitation)")
    }
    print("\n------------------------------------------------------------")
    let passCount = reports.filter(\.passed).count
    print("Summary: \(passCount)/\(reports.count) scenarios PASSED")
    print("------------------------------------------------------------")
}

exit(allPassed ? 0 : 1)
