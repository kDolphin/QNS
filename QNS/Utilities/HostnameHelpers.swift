import Foundation

enum HostnameHelpers {
    /// Includes legacy Chinese/English placeholders from older persisted results.
    static let unknownPlaceholders: Set<String> = [
        "未知主机名",
        "unknown",
        "unknown host",
        "unknown hostname",
        "n/a",
        ""
    ]

    static func isMissing(_ hostname: String?) -> Bool {
        guard let h = hostname?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return true
        }
        return unknownPlaceholders.contains(h.lowercased())
            || unknownPlaceholders.contains(h)
            || LocalizedLabels.legacyUnknownHostnames.contains(h)
    }

    /// Clean and validate a candidate hostname; returns nil if unusable.
    static func sanitize(_ raw: String?) -> String? {
        guard var name = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else {
            return nil
        }
        if name.hasSuffix(".") { name = String(name.dropLast()) }
        if name.lowercased().hasSuffix(".local") {
            name = String(name.dropLast(6))
        }
        let lower = name.lowercased()
        if isMissing(name) { return nil }
        if lower.contains("in-addr.arpa") || lower.contains("ip6.arpa") { return nil }
        let invalid = ["prisoner.iana.org", "blackhole", "localhost", ".invalid", ".test", "example.com", "example.org", "example.net"]
        for p in invalid where lower.contains(p) { return nil }
        // NetBIOS padding garbage
        if name.allSatisfy({ $0 == " " || $0 == "\0" || $0 == "A" }) { return nil }
        return name
    }
}
