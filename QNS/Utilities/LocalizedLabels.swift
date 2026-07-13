import Foundation

/// UI-facing localized labels and legacy placeholder detection for persisted scan data.
enum LocalizedLabels {
    static var unknownVendor: String { String(localized: "unknown_vendor") }

    /// Values written by older builds before full localization.
    static let legacyUnknownVendors: Set<String> = ["未知厂商", "Unknown vendor"]
    static let legacyUnknownHostnames: Set<String> = ["未知主机名"]

    static func isPlaceholderVendor(_ value: String) -> Bool {
        if value == unknownVendor { return true }
        if value == String(localized: "vendor_privacy_mac") { return true }
        if value == String(localized: "vendor_invalid_mac") { return true }
        return legacyUnknownVendors.contains(value)
    }

    static func isKnownVendor(_ value: String?) -> Bool {
        guard let value, !value.isEmpty else { return false }
        return !isPlaceholderVendor(value)
    }
}