import Foundation

enum MACFormat: String, CaseIterable, Identifiable {
    case cisco
    case windows
    case unix
    case huawei

    var id: String { rawValue }
}

enum MACAddressUtils {
    static let allFormats: [MACFormat] = MACFormat.allCases

    static func format(_ macAddress: String, to format: MACFormat) -> String {
        let separators = [":", "-", "."]
        var parts: [String] = []

        for separator in separators {
            if macAddress.contains(separator) {
                parts = macAddress.components(separatedBy: separator)
                break
            }
        }

        if parts.isEmpty {
            let clean = macAddress.replacingOccurrences(of: " ", with: "")
            if clean.count == 12 {
                parts = stride(from: 0, to: 12, by: 2).map {
                    String(clean.dropFirst($0).prefix(2))
                }
            } else if clean.count == 8 {
                parts = stride(from: 0, to: 8, by: 4).map {
                    String(clean.dropFirst($0).prefix(4))
                }
            }
        }

        if parts.count == 6 {
            parts = parts.map { part in
                let padded = String(repeating: "0", count: max(0, 2 - part.count)) + part
                return String(padded.suffix(2))
            }
        } else if parts.count == 3 {
            parts = parts.map { part in
                let padded = String(repeating: "0", count: max(0, 4 - part.count)) + part
                return String(padded.suffix(4))
            }
        }

        let cleanMAC = parts.joined().lowercased()
        guard cleanMAC.count == 12 else {
            return macAddress
        }
        return formatCleanMAC(cleanMAC, to: format)
    }

    private static func formatCleanMAC(_ cleanMAC: String, to format: MACFormat) -> String {
        switch format {
        case .cisco:
            return "\(cleanMAC.prefix(4)).\(cleanMAC.dropFirst(4).prefix(4)).\(cleanMAC.suffix(4))"
        case .windows:
            return stride(from: 0, to: 12, by: 2)
                .map { String(cleanMAC.dropFirst($0).prefix(2)) }
                .joined(separator: "-")
        case .unix:
            return stride(from: 0, to: 12, by: 2)
                .map { String(cleanMAC.dropFirst($0).prefix(2)) }
                .joined(separator: ":")
        case .huawei:
            return "\(cleanMAC.prefix(4))-\(cleanMAC.dropFirst(4).prefix(4))-\(cleanMAC.suffix(4))"
        }
    }

    static func formatName(_ format: MACFormat) -> String {
        switch format {
        case .cisco: return "Cisco"
        case .windows: return "Windows"
        case .unix: return "Unix"
        case .huawei: return "Huawei"
        }
    }

    static func formatDescription(_ format: MACFormat) -> (name: String, example: String, description: String) {
        switch format {
        case .cisco:
            return (String(localized: "mac_format_cisco"), "a45e.601b.2c3d", String(localized: "mac_format_cisco_desc"))
        case .windows:
            return (String(localized: "mac_format_windows"), "a4-5e-60-1b-2c-3d", String(localized: "mac_format_windows_desc"))
        case .unix:
            return (String(localized: "mac_format_unix"), "a4:5e:60:1b:2c:3d", String(localized: "mac_format_unix_desc"))
        case .huawei:
            return (String(localized: "mac_format_huawei"), "a45e-601b-2c3d", String(localized: "mac_format_huawei_desc"))
        }
    }
}
