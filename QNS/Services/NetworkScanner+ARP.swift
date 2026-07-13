import Foundation

// MARK: - ARP / MAC resolution
extension NetworkScanner {
    func invalidateLocalARPCache() {
        localARPTableCache = nil
        localARPTableCacheTime = nil
        ARPTable.invalidateMemo()
    }

    func getMACAddress(for ip: String) async -> String? {
        if let cached = localARPTableCache?[ip] { return cached }
        if let mac = ARPTable.load(force: false)[ip] { return mac }
        return await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                cont.resume(returning: ARPTable.lookup(ip))
            }
        }
    }

    func getLocalARP(for ip: String) async -> String? {
        await getMACAddress(for: ip)
    }

    /// Multi-pass MAC resolution after host discovery.
    /// Fast path: one full table dump. Exhaustive: retries + per-IP + interface + caller SNMP.
    @discardableResult
    func resolveMACsAggressively(maxRounds: Int = 3) async -> Int {
        await setCurrentTask(String(localized: "task_arp_fill"))

        var totalFilled = 0
        // Round delays: let kernel complete neighbors after mass fping on /23
        let delaysNs: [UInt64] = [50_000_000, 200_000_000, 400_000_000]

        for round in 0..<maxRounds {
            if shouldStop { break }
            if round > 0 {
                try? await Task.sleep(nanoseconds: delaysNs[min(round, delaysNs.count - 1)])
            }

            let table: [String: String] = await withCheckedContinuation { cont in
                DispatchQueue.global(qos: .userInitiated).async {
                    if round > 0 { ARPTable.invalidateMemo() }
                    var merged = ARPTable.load(force: round > 0)
                    // Overlay local interface MACs (ifconfig often works when arp Process is empty)
                    let local = ARPTable.localInterfaceMACs()
                    for (ip, mac) in local { merged[ip] = mac }
                    cont.resume(returning: merged)
                }
            }

            if !table.isEmpty {
                localARPTableCache = table
                localARPTableCacheTime = Date()
            }

            let filled = await applyMACTable(table, source: "ARP-R\(round + 1)")
            totalFilled += filled
            AppLog.info("MAC resolve round \(round + 1): table=\(table.count) filled=\(filled)")

            let remaining = await missingMACCount()
            if remaining == 0 { break }
        }

        // Per-IP arp -n only on-link. Cross-L3 remote subnets never appear in local ARP;
        // probing hundreds of hosts here only stalls the "Resolving MAC" status bar.
        let onLink = await MainActor.run {
            if let range = self.scanningSession?.networkRange {
                return self.isLocalNetworkRange(range)
            }
            return true
        }
        let missing = await missingMACIPs()
        if onLink, !missing.isEmpty, !shouldStop {
            // Cap stragglers so a half-full table cannot pin the UI for minutes
            let capped = Array(missing.prefix(64))
            AppLog.info("MAC per-IP lookup for \(capped.count)/\(missing.count) hosts (on-link)")
            let filled = await lookupMACsIndividually(capped)
            totalFilled += filled
        } else if !missing.isEmpty {
            AppLog.info("MAC per-IP skipped (cross-L3 or empty); missing=\(missing.count) — rely on SNMP")
        }

        await MainActor.run {
            self.noteResultsChanged()
            self.sessionManager?.saveSessions()
        }
        AppLog.info("MAC resolve done: filled≈\(totalFilled), still missing=\(await missingMACCount())")
        return totalFilled
    }

    /// Apply a pre-built ip→mac map (e.g. SNMP ARP table) onto current results.
    @discardableResult
    func applyMACTable(_ table: [String: String], source: String) async -> Int {
        guard !table.isEmpty else { return 0 }
        return await MainActor.run { () -> Int in
            guard let session = self.scanningSession else { return 0 }
            let range = session.networkRange
            var filled = 0
            for result in session.scanResults {
                // Prefer non-placeholder MAC from table; upgrade 02:00:00… if better available
                if let mac = table[result.ip] {
                    let cur = result.macAddress?.replacingOccurrences(of: ":", with: "").uppercased() ?? ""
                    let isPlaceholder = cur.isEmpty || cur == "000000000000" || cur == "020000000000"
                    if result.macAddress == nil || isPlaceholder {
                        result.macAddress = mac
                        filled += 1
                        AppLog.debug("MAC[\(source)]: \(result.ip) → \(mac)")
                    }
                }
            }
            // Add same-subnet neighbors only — never network/broadcast (.0 / .255 etc.)
            if source.hasPrefix("ARP") || source.hasPrefix("SNMP") {
                let known = Set(session.scanResults.map(\.ip))
                for (ip, mac) in table {
                    guard !known.contains(ip) else { continue }
                    guard LocalNetworkInfo.isUnicastHostIP(ip, in: range) else { continue }
                    let row = ScanResult(
                        ip: ip,
                        isAlive: true,
                        method: source.hasPrefix("SNMP") ? "SNMP" : "ARP",
                        responseTime: 0,
                        macAddress: mac
                    )
                    session.scanResults.append(row)
                    filled += 1
                }
                session.scanResults.sort { $0.ip.localizedStandardCompare($1.ip) == .orderedAscending }
            }
            // Drop any network/broadcast rows that already slipped in
            let before = session.scanResults.count
            session.scanResults.removeAll { !LocalNetworkInfo.isUnicastHostIP($0.ip, in: range) }
            if session.scanResults.count != before {
                AppLog.info("Removed \(before - session.scanResults.count) non-host IPs (network/broadcast)")
                filled += 0
            }
            if filled > 0 || session.scanResults.count != before {
                self.noteResultsChanged()
            }
            return filled
        }
    }

    private func missingMACCount() async -> Int {
        await MainActor.run {
            self.scanningSession?.scanResults.filter { $0.macAddress == nil }.count ?? 0
        }
    }

    private func missingMACIPs() async -> [String] {
        await MainActor.run {
            self.scanningSession?.scanResults.compactMap { $0.macAddress == nil ? $0.ip : nil } ?? []
        }
    }

    private func lookupMACsIndividually(_ ips: [String]) async -> Int {
        var filled = 0
        let batchSize = 12
        for i in stride(from: 0, to: ips.count, by: batchSize) {
            if shouldStop { break }
            let batch = Array(ips[i..<min(i + batchSize, ips.count)])
            let pairs: [(String, String)] = await withTaskGroup(of: (String, String?).self) { group in
                for ip in batch {
                    group.addTask {
                        let mac = await withCheckedContinuation { cont in
                            DispatchQueue.global(qos: .userInitiated).async {
                                cont.resume(returning: ARPTable.lookup(ip))
                            }
                        }
                        return (ip, mac)
                    }
                }
                var out: [(String, String)] = []
                for await (ip, mac) in group {
                    if let mac { out.append((ip, mac)) }
                }
                return out
            }
            if !pairs.isEmpty {
                let map = Dictionary(pairs, uniquingKeysWith: { _, new in new })
                filled += await applyMACTable(map, source: "ARP-n")
            }
        }
        return filled
    }

    /// Legacy entry used by older call sites.
    func fillMissingMACsFromARP() async {
        _ = await resolveMACsAggressively(maxRounds: 3)
    }

    func getSNMPMAC(for ip: String, config: SNMPConfig) async -> String? {
        for snmpPath in AppConstants.snmpPaths {
            guard FileManager.default.fileExists(atPath: snmpPath) else { continue }
            let result = await ProcessRunner.run(
                executable: snmpPath,
                arguments: [
                    "-v", config.version,
                    "-c", config.community,
                    config.deviceIP,
                    AppConstants.arpTableOID
                ],
                timeout: AppConstants.snmpTimeout
            )
            guard let result, result.exitCode == 0 else { continue }
            return parseSNMPARPOutput(result.stdoutString, targetIP: ip)
        }
        return nil
    }

    func parseSNMPARPOutput(_ output: String, targetIP: String) -> String? {
        for line in output.components(separatedBy: .newlines) {
            if line.contains("STRING:") || line.contains("Hex-STRING:") {
                if let oidRange = line.range(of: #"\.(\d+\.\d+\.\d+\.\d+)\s*="#, options: .regularExpression) {
                    let oidMatch = String(line[oidRange])
                    if let ipRange = oidMatch.range(of: #"(\d+\.\d+\.\d+\.\d+)"#, options: .regularExpression) {
                        let ip = String(oidMatch[ipRange])
                        guard ip == targetIP else { continue }
                        if let stringRange = line.range(of: #"(?:Hex-)?STRING:\s*(.+)"#, options: .regularExpression) {
                            let macPart = String(line[stringRange])
                                .replacingOccurrences(of: "STRING:", with: "")
                                .replacingOccurrences(of: "Hex-STRING:", with: "")
                                .trimmingCharacters(in: .whitespaces)
                            if macPart.contains(":") {
                                return ARPTable.normalizeMAC(macPart)
                            }
                            let hexComponents = macPart.components(separatedBy: " ").filter { !$0.isEmpty }
                            if hexComponents.count == 6 {
                                return hexComponents.map { $0.count == 1 ? "0\($0)" : $0 }
                                    .joined(separator: ":").uppercased()
                            }
                        }
                    }
                }
            }
        }
        return nil
    }
}
