import Foundation

/// Fast + exhaustive MAC vendor resolution.
/// Order: classify privacy/LAA → memory cache → disk OUI DB → online APIs → persist hits.
enum VendorLookup {
    private static let lock = NSLock()
    private static var memoryCache: [String: String] = [:]
    private static var ouiDB: [String: String]?
    private static let userDefaultsKey = "QNS_OUI_API_CACHE"
    private static let unknownMarkers: Set<String> = [
        "UNKNOWN VENDOR", "UNKNOWN", "NOT FOUND", "N/A", ""
    ]

    /// Locally administered / privacy MAC (U/L bit set) — no IEEE OUI.
    static func isLocallyAdministered(_ mac: String) -> Bool {
        let hex = mac.replacingOccurrences(of: "[:\\-.]", with: "", options: .regularExpression)
        guard hex.count >= 2,
              let first = UInt8(hex.prefix(2), radix: 16) else {
            return false
        }
        return (first & 0x02) != 0
    }

    static func isPlaceholderMAC(_ mac: String) -> Bool {
        let h = mac.replacingOccurrences(of: "[:\\-.]", with: "", options: .regularExpression).uppercased()
        return h == "000000000000" || h == "020000000000" || h.allSatisfy({ $0 == "0" })
    }

    static func oui(from mac: String) -> String? {
        let hex = mac.replacingOccurrences(of: "[:\\-.]", with: "", options: .regularExpression).uppercased()
        guard hex.count >= 6 else { return nil }
        return String(hex.prefix(6))
    }

    /// Synchronous best-effort (local only). Use for UI instant paint.
    static func lookupLocal(mac: String) -> String? {
        if isPlaceholderMAC(mac) {
            return String(localized: "vendor_invalid_mac")
        }
        if isLocallyAdministered(mac) {
            return String(localized: "vendor_privacy_mac")
        }
        guard let key = oui(from: mac) else { return nil }

        lock.lock()
        if let hit = memoryCache[key] {
            lock.unlock()
            return hit
        }
        lock.unlock()

        loadDiskCachesIfNeeded()

        lock.lock()
        defer { lock.unlock() }
        if let hit = memoryCache[key] { return hit }
        if let hit = ouiDB?[key] {
            memoryCache[key] = hit
            return hit
        }
        return nil
    }

    /// Full lookup including online APIs.
    static func lookup(mac: String) async -> String {
        if let local = lookupLocal(mac: mac) {
            return local
        }
        guard let key = oui(from: mac), !isLocallyAdministered(mac) else {
            return String(localized: "vendor_privacy_mac")
        }

        if let online = await queryOnline(oui: key) {
            persist(oui: key, vendor: online)
            return online
        }
        return String(localized: "unknown_vendor")
    }

    /// Batch resolve; local/cache first, then online for misses (controlled concurrency).
    static func lookupMany(macs: [String], concurrency: Int = 6) async -> [String: String] {
        var result: [String: String] = [:]
        var needAPI: [String] = []

        for mac in macs {
            if let v = lookupLocal(mac: mac) {
                result[mac] = v
            } else if !isLocallyAdministered(mac), !isPlaceholderMAC(mac) {
                needAPI.append(mac)
            } else {
                result[mac] = String(localized: "vendor_privacy_mac")
            }
        }

        // Dedupe by OUI for API calls
        var ouiToMacs: [String: [String]] = [:]
        for mac in needAPI {
            guard let o = oui(from: mac) else { continue }
            ouiToMacs[o, default: []].append(mac)
        }

        let ouis = Array(ouiToMacs.keys)
        for i in stride(from: 0, to: ouis.count, by: concurrency) {
            let batch = Array(ouis[i..<min(i + concurrency, ouis.count)])
            await withTaskGroup(of: (String, String?).self) { group in
                for o in batch {
                    group.addTask { (o, await queryOnline(oui: o)) }
                }
                for await (o, vendor) in group {
                    let name = vendor ?? String(localized: "unknown_vendor")
                    if vendor != nil {
                        persist(oui: o, vendor: name)
                    }
                    for mac in ouiToMacs[o] ?? [] {
                        result[mac] = name
                    }
                }
            }
            // Mild pacing to avoid rate limits
            if i + concurrency < ouis.count {
                try? await Task.sleep(nanoseconds: 150_000_000)
            }
        }
        return result
    }

    // MARK: - Online

    private static func queryOnline(oui: String) async -> String? {
        // maclookup expects MAC-like or OUI; colon form is fine
        let pretty = "\(oui.prefix(2)):\(oui.dropFirst(2).prefix(2)):\(oui.dropFirst(4).prefix(2))"
        if let v = await queryMacLookup(pretty) { return v }
        if let v = await queryMacVendors(pretty) { return v }
        return nil
    }

    private static func queryMacLookup(_ macOrOui: String) async -> String? {
        guard let url = URL(string: "https://api.maclookup.app/v2/macs/\(macOrOui)") else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = 6
        req.setValue("QNS/0.1 (macOS)", forHTTPHeaderField: "User-Agent")
        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { return nil }
            guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
            if let isRand = json["isRand"] as? Bool, isRand {
                return String(localized: "vendor_privacy_mac")
            }
            if let success = json["success"] as? Bool, success,
               let found = json["found"] as? Bool, found,
               let company = json["company"] as? String,
               !company.isEmpty {
                return company
            }
        } catch {
            AppLog.debug("maclookup fail: \(error.localizedDescription)")
        }
        return nil
    }

    private static func queryMacVendors(_ macOrOui: String) async -> String? {
        guard let url = URL(string: "https://api.macvendors.com/\(macOrOui)") else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = 6
        req.setValue("QNS/0.1 (macOS)", forHTTPHeaderField: "User-Agent")
        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { return nil }
            let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if text.isEmpty { return nil }
            if text.localizedCaseInsensitiveContains("not found") { return nil }
            if text.contains("{\"errors\"") { return nil }
            return text
        } catch {
            AppLog.debug("macvendors fail: \(error.localizedDescription)")
        }
        return nil
    }

    // MARK: - Caches / DB

    private static func loadDiskCachesIfNeeded() {
        lock.lock()
        let needDB = ouiDB == nil
        lock.unlock()
        if needDB {
            loadOUIDB()
        }
        loadUserDefaultsCache()
    }

    private static func loadOUIDB() {
        var map: [String: String] = [:]
        let urls = resourceOUIURLs()
        for url in urls {
            guard let text = try? String(contentsOf: url, encoding: .utf8) else { continue }
            for line in text.split(whereSeparator: \.isNewline) {
                let parts = line.split(separator: "\t", maxSplits: 1).map(String.init)
                guard parts.count == 2 else { continue }
                let key = parts[0].uppercased()
                if key.count == 6 { map[key] = parts[1] }
            }
            if !map.isEmpty {
                AppLog.info("OUI DB loaded \(map.count) from \(url.lastPathComponent)")
                break
            }
        }
        lock.lock()
        ouiDB = map
        lock.unlock()
    }

    private static func resourceOUIURLs() -> [URL] {
        var urls: [URL] = []
        // App bundle
        if let u = Bundle.main.url(forResource: "oui", withExtension: "tsv") {
            urls.append(u)
        }
        if let res = Bundle.main.resourceURL?.appendingPathComponent("oui.tsv") {
            urls.append(res)
        }
        // Dev: next to executable / project Resources
        let exe = Bundle.main.bundleURL
        urls.append(exe.appendingPathComponent("Contents/Resources/oui.tsv"))
        urls.append(exe.deletingLastPathComponent().appendingPathComponent("Resources/oui.tsv"))
        // Absolute project path fallback when running from build/
        urls.append(URL(fileURLWithPath: #file)
            .deletingLastPathComponent() // Utilities
            .deletingLastPathComponent() // QNS
            .appendingPathComponent("Resources/oui.tsv"))
        return urls
    }

    private static func loadUserDefaultsCache() {
        guard let dict = UserDefaults.standard.dictionary(forKey: userDefaultsKey) as? [String: String] else {
            return
        }
        lock.lock()
        for (k, v) in dict {
            if memoryCache[k] == nil { memoryCache[k] = v }
        }
        lock.unlock()
    }

    private static func persist(oui: String, vendor: String) {
        let v = vendor.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !v.isEmpty, !unknownMarkers.contains(v.uppercased()) else { return }

        lock.lock()
        memoryCache[oui] = v
        lock.unlock()

        var dict = UserDefaults.standard.dictionary(forKey: userDefaultsKey) as? [String: String] ?? [:]
        dict[oui] = v
        // Cap growth
        if dict.count > 5000 {
            dict = Dictionary(uniqueKeysWithValues: dict.suffix(4000))
        }
        UserDefaults.standard.set(dict, forKey: userDefaultsKey)
    }
}
