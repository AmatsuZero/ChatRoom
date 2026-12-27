import SwiftUI
#if os(macOS)
import AppKit
#endif

@main
struct ChatRoomApp: App {
    @State private var viewModel: ChatRoomViewModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var isAppInactive: Bool = false

    init() {
        let profile = Self.parseProfileArgument(from: CommandLine.arguments)
        _viewModel = State(initialValue: ChatRoomViewModel(profile: profile))
    }

    var body: some Scene {
        WindowGroup("ChatRoom · \(viewModel.profile)") {
            ZStack {
                Group {
                    if viewModel.isJoined {
                        ChatRoomView(viewModel: viewModel)
                    } else {
                        JoinRoomView(viewModel: viewModel)
                    }
                }
                .blur(radius: shouldShowPrivacyBlur ? 18 : 0)

                if shouldShowPrivacyBlur {
                    PrivacyBlurOverlay()
                        .transition(.opacity)
                }
            }
            .animation(.easeInOut(duration: 0.18), value: shouldShowPrivacyBlur)
            .onChange(of: scenePhase) { _, newPhase in
                isAppInactive = (newPhase != .active)
            }
            #if os(macOS)
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in
                isAppInactive = true
            }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                isAppInactive = false
            }
            .frame(minWidth: 780, minHeight: 560)
            #endif
        }
    }

    private var shouldShowPrivacyBlur: Bool {
        viewModel.isJoined && isAppInactive
    }

    private static func parseProfileArgument(from arguments: [String]) -> String {
        for index in 0..<(arguments.count - 1) where arguments[index] == "--profile" {
            let candidate = arguments[index + 1].trimmingCharacters(in: .whitespacesAndNewlines)
            if !candidate.isEmpty {
                return candidate
            }
        }
        return "default"
    }
}
