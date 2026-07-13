import SwiftUI
import AppKit
import Network

@main
struct QNSApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup {
            AppRootView()
        }
        .defaultSize(width: 1100, height: 680)
        .windowResizability(.automatic)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button(String(localized: "menu_about")) {
                    NSApplication.shared.orderFrontStandardAboutPanel(options: [
                        .applicationName: "QNS",
                        .applicationVersion: AppInfo.aboutVersionLine,
                        .credits: "Quick Network Scanner for macOS\nhttps://github.com/kDolphin/QNS"
                    ])
                }
            }
        }
    }
}

/// Soft-triggers Local Network privacy (macOS Sequoia+) so LAN tools are not silent-empty.
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var pathMonitor: NWPathMonitor?
    private var warmupConnection: NWConnection?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { _ in }
        monitor.start(queue: DispatchQueue.global(qos: .utility))
        pathMonitor = monitor

        // Lightweight local UDP touch (gateway-ish broadcast of local subnet is not required).
        // Connecting to the loopback-adjacent path still engages the local network stack.
        let conn = NWConnection(host: "224.0.0.251", port: 5353, using: .udp)
        conn.stateUpdateHandler = { _ in }
        conn.start(queue: DispatchQueue.global(qos: .utility))
        warmupConnection = conn

        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { [weak self] in
            self?.warmupConnection?.cancel()
            self?.warmupConnection = nil
        }
    }
}
