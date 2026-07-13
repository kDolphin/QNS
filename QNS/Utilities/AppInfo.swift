import Foundation

/// App version from Info.plist — bump `CFBundleShortVersionString` before each release.
enum AppInfo {
    static var version: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
    }

    static var build: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "?"
    }

    static var versionLabel: String {
        "v\(version)"
    }

    static var aboutVersionLine: String {
        "Version \(version) (\(build))"
    }
}