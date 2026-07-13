import Foundation
import Network
import SystemConfiguration

// MARK: - SNMP
extension NetworkScanner {
    func batchQuerySNMPMACs() async {
        let range = scanningSession?.networkRange ?? "?"
        let missingBefore = scanningSession?.scanResults.filter { $0.macAddress == nil }.count ?? 0
        AppLog.info("SNMP path start range=\(range) results=\(scanningSession?.scanResults.count ?? 0) missingMAC=\(missingBefore)")
        await setCurrentTask(String(localized: "task_snmp"))

        // Always discover config (manual → cache → auto), then always walk when possible
        // so switch ARP can fill MACs and add same-subnet neighbors even if local ARP was full.
        let snmpConfig = await autoDiscoverSNMP()

        guard let config = snmpConfig else {
            AppLog.info("SNMP path abort: no usable config (manual/cache/auto all failed)")
            return
        }

        await MainActor.run {
            // Only surface agents that belong to the scanned subnet in the session UI.
            // Foreign cores (e.g. 172.21.231.254 while scanning 10.237.153.0/24) may still
            // be used for a walk, but must not reappear as "configured SNMP" after the user clears.
            if scanningSession?.snmpConfig?.isManual != true {
                if let range = scanningSession?.networkRange,
                   LocalNetworkInfo.isInSameNetwork(config.deviceIP, range) {
                    scanningSession?.snmpConfig = config
                }
                // else leave session config nil / previous manual-only state
            }
        }

        AppLog.info("SNMP using \(config.deviceIP) v\(config.version) community=\(config.community) manual=\(config.isManual)")
        await setCurrentTask(String(localized: "task_snmp_arp"))

        // Always register an on-range SNMP agent as a discovered host (ICMP may be blocked).
        await ensureSNMPAgentListed(config: config)

        var arpTable: [String: String]?
        if let cached = cachedARPTable {
            AppLog.info("SNMP using in-memory ARP cache (\(cached.count) entries)")
            arpTable = cached
            cachedARPTable = nil
        } else {
            arpTable = await getSNMPARPTable(config: config)
        }

        if let arpTable {
            let filled = await applyMACTable(arpTable, source: "SNMP")
            let missingAfter = await MainActor.run {
                self.scanningSession?.scanResults.filter { $0.macAddress == nil }.count ?? 0
            }
            AppLog.info("SNMP ARP applied: table=\(arpTable.count) filled/added≈\(filled) stillMissingMAC=\(missingAfter)")
            await MainActor.run { self.noteResultsChanged() }

            let needDeviceMAC = await MainActor.run {
                scanningSession?.scanResults.contains { $0.ip == config.deviceIP && $0.macAddress == nil } ?? false
            }
            if needDeviceMAC, let mac = await getSNMPDeviceMAC(config: config) {
                await MainActor.run {
                    if let row = self.scanningSession?.scanResults.first(where: { $0.ip == config.deviceIP }) {
                        row.macAddress = mac
                        self.noteResultsChanged()
                        AppLog.info("MAC[SNMP-device]: \(config.deviceIP) → \(mac)")
                    }
                }
            }
        } else {
            AppLog.info("SNMP ARP walk failed on \(config.deviceIP)")
        }
        AppLog.info("SNMP path done range=\(range)")
    }

    /// Ensure the SNMP agent appears in results when it sits in the scanned CIDR.
    private func ensureSNMPAgentListed(config: SNMPConfig) async {
        guard let range = scanningSession?.networkRange,
              LocalNetworkInfo.isInSameNetwork(config.deviceIP, range),
              LocalNetworkInfo.isUnicastHostIP(config.deviceIP, in: range) else {
            return
        }
        await MainActor.run {
            guard let session = self.scanningSession else { return }
            if session.scanResults.contains(where: { $0.ip == config.deviceIP }) { return }
            let row = ScanResult(
                ip: config.deviceIP,
                isAlive: true,
                method: "SNMP",
                responseTime: 0,
                macAddress: nil
            )
            session.scanResults.append(row)
            session.scanResults.sort { $0.ip.localizedStandardCompare($1.ip) == .orderedAscending }
            self.noteResultsChanged()
            AppLog.info("SNMP agent listed as host \(config.deviceIP)")
        }
    }
    
    func countUnmatchedIPs(arpTable: [String: String]) async -> Int {
        return await MainActor.run {
            guard let results = scanningSession?.scanResults else { return 0 }
            
            // Count hosts with no MAC and no ARP-table entry
            let unmatchedCount = results.filter { result in
                result.macAddress == nil && arpTable[result.ip] == nil
            }.count
            
            return unmatchedCount
        }
    }
    
    func autoDiscoverSNMP() async -> SNMPConfig? {
        guard let networkRange = scanningSession?.networkRange else {
            AppLog.info("SNMP discover: no networkRange")
            return nil
        }
        
        AppLog.info("SNMP discover start range=\(networkRange)")
        
        // 1) Manual session config (UI)
        if let sessionConfig = scanningSession?.snmpConfig, sessionConfig.isManual {
            AppLog.info("SNMP try source=manual \(sessionConfig.deviceIP)")
            if await testSNMPConfig(sessionConfig) {
                AppLog.info("SNMP ok source=manual \(sessionConfig.deviceIP)")
                saveCachedSNMPConfig(sessionConfig, for: networkRange)
                return sessionConfig
            }
            AppLog.info("SNMP fail source=manual \(sessionConfig.deviceIP)")
        }
        
        // 2) Per-range cache — only if the agent IP is *inside* the scanned CIDR.
        //    Old builds could cache 172.21.231.254 under 10.237.153.0/24; discard those.
        if let cached = loadCachedSNMPConfig(for: networkRange) {
            if !LocalNetworkInfo.isInSameNetwork(cached.deviceIP, networkRange) {
                AppLog.info("SNMP cache ignore off-range agent \(cached.deviceIP) for \(networkRange)")
                clearCachedSNMPConfig(for: networkRange)
            } else {
                AppLog.info("SNMP try source=cache \(cached.deviceIP) community=\(cached.community)")
                if await testSNMPConfig(cached) {
                    AppLog.info("SNMP ok source=cache \(cached.deviceIP)")
                    saveLastGoodSNMPAgent(cached)
                    return cached
                }
                AppLog.info("SNMP fail source=cache (stale) — clearing \(cached.deviceIP)")
                clearCachedSNMPConfig(for: networkRange)
            }
        }

        // 3) Auto: one agent IP at a time, one community at a time — avoids multi-IP UDP storms
        //    on cores (e.g. S5720). Ping alive gateways first; then first/last-host priority order.
        let baseCandidates = getSNMPCandidateIPs(from: networkRange)
        let onRangeIPs = await snmpCandidatesProbeOrder(baseCandidates)
        AppLog.info("SNMP on-range probe order (\(onRangeIPs.count)): \(onRangeIPs.joined(separator: ", "))")

        if !onRangeIPs.isEmpty {
            AppLog.info("SNMP auto wave=on-range serial primary")
            if let config = await probeSNMPAgentsSerial(
                deviceIPs: onRangeIPs,
                communities: AppConstants.snmpCommunitiesPrimary
            ) {
                AppLog.info("SNMP ok source=auto \(config.deviceIP) community=\(config.community) (on-range primary)")
                saveCachedSNMPConfig(config, for: networkRange)
                saveLastGoodSNMPAgent(config)
                return config
            }
            AppLog.info("SNMP auto wave=on-range serial secondary")
            if let config = await probeSNMPAgentsSerial(
                deviceIPs: onRangeIPs,
                communities: AppConstants.snmpCommunitiesSecondary
            ) {
                AppLog.info("SNMP ok source=auto \(config.deviceIP) community=\(config.community) (on-range secondary)")
                saveCachedSNMPConfig(config, for: networkRange)
                saveLastGoodSNMPAgent(config)
                return config
            }
        } else {
            AppLog.info("SNMP on-range candidates empty for \(networkRange)")
        }

        // Wave B — route / local core only after on-range exhausted (same serial probe)
        let allCandidates = buildSNMPAgentCandidates(for: networkRange)
        let foreignIPs = allCandidates.filter { !LocalNetworkInfo.isInSameNetwork($0, networkRange) }
        AppLog.info("SNMP foreign candidates: \(foreignIPs.joined(separator: ", "))")
        if !foreignIPs.isEmpty {
            if let config = await probeSNMPAgentsSerial(
                deviceIPs: foreignIPs,
                communities: AppConstants.snmpCommunitiesPrimary
            ) {
                AppLog.info("SNMP ok source=auto \(config.deviceIP) community=\(config.community) (foreign)")
                return config
            }
        }

        AppLog.info("SNMP discover exhausted — no agent (check community / ACL / manual SNMP on session)")
        return nil
    }

    /// Probe agent IPs sequentially; per IP, try communities in order. First success wins.
    private func probeSNMPAgentsSerial(
        deviceIPs: [String],
        communities: [String]
    ) async -> SNMPConfig? {
        guard !deviceIPs.isEmpty, !communities.isEmpty else { return nil }
        for ip in deviceIPs {
            if shouldStop { return nil }
            for community in communities {
                if shouldStop { return nil }
                let config = SNMPConfig(
                    deviceIP: ip,
                    community: community,
                    version: AppConstants.defaultSNMPVersion,
                    isManual: false
                )
                if await testSNMPConfig(config) {
                    return config
                }
            }
        }
        return nil
    }
    /// Candidates for SNMP *agent* (not scan targets). **Order is probe priority.**
    /// 1) Target subnet gateway quartet  2) route toward target  3) local core helpers last.
    func buildSNMPAgentCandidates(for networkRange: String) -> [String] {
        var list: [String] = []
        var seen = Set<String>()
        func add(_ ip: String?) {
            guard let ip, !ip.isEmpty, seen.insert(ip).inserted else { return }
            list.append(ip)
        }

        // --- Priority 1: scanned subnet (first host, last host, last-1, last-2) ---
        for ip in getSNMPCandidateIPs(from: networkRange) { add(ip) }

        // --- Priority 2: L3 next-hop toward that subnet (core may hold remote ARP) ---
        if let net = networkRange.split(separator: "/").first {
            add(LocalNetworkInfo.routeGateway(to: String(net)))
            if let first = getSNMPCandidateIPs(from: networkRange).first {
                add(LocalNetworkInfo.routeGateway(to: first))
            }
        }

        // --- Priority 3: only if target agents fail — local LAN / last-good / default GW ---
        // (Previously these could run first via lastGood early-return or ICMP-up reorder.)
        let localRange = LocalNetworkInfo.localNetworkRange()
        if localRange != networkRange {
            for ip in getSNMPCandidateIPs(from: localRange) { add(ip) }
            if let cached = loadCachedSNMPConfig(for: localRange) {
                add(cached.deviceIP)
            }
        }
        add(LocalNetworkInfo.defaultGateway())
        if let last = loadLastGoodSNMPAgent() {
            // Prefer last-good only when it belongs to the range we are scanning
            if LocalNetworkInfo.isInSameNetwork(last.deviceIP, networkRange) {
                add(last.deviceIP)
            } else {
                // Still try as last resort for cross-L3 core, but after all of the above
                add(last.deviceIP)
            }
        }

        return list
    }
    
    private static let lastGoodSNMPKey = "SNMPCache_lastGoodAgent"
    
    func saveLastGoodSNMPAgent(_ config: SNMPConfig) {
        UserDefaults.standard.set([
            "deviceIP": config.deviceIP,
            "community": config.community,
            "version": config.version
        ], forKey: Self.lastGoodSNMPKey)
    }
    
    func loadLastGoodSNMPAgent() -> SNMPConfig? {
        guard let d = UserDefaults.standard.dictionary(forKey: Self.lastGoodSNMPKey) as? [String: String],
              let ip = d["deviceIP"], let c = d["community"], let v = d["version"] else {
            return nil
        }
        return SNMPConfig(deviceIP: ip, community: c, version: v, isManual: false)
    }
    
    /// Reachable SNMP gateway IPs, in the same order as `candidates` (fping or parallel ping).
    func reachableSNMPCandidates(_ candidates: [String]) async -> [String] {
        guard !candidates.isEmpty else { return [] }
        if isFpingAvailable() {
            AppLog.info("SNMP reachability fping: \(candidates.joined(separator: ", "))")
            let alive = await batchPing(candidates, timeout: "300")
            return candidates.filter { alive.contains($0) }
        }
        AppLog.info("SNMP reachability ping: \(candidates.joined(separator: ", "))")
        var aliveSet = Set<String>()
        await withTaskGroup(of: (String, Bool).self) { group in
            for ip in candidates {
                group.addTask {
                    (ip, await self.quickPing(ip))
                }
            }
            for await (ip, isOnline) in group where isOnline {
                aliveSet.insert(ip)
            }
        }
        return candidates.filter { aliveSet.contains($0) }
    }

    /// Probe order: ICMP-alive gateways first, then still-probe the rest — each tier keeps
    /// `getSNMPCandidateIPs` order (first host, last host, last-1, last-2).
    func snmpCandidatesProbeOrder(_ candidates: [String]) async -> [String] {
        guard !candidates.isEmpty else { return [] }
        let reachable = await reachableSNMPCandidates(candidates)
        let reachableSet = Set(reachable)
        let unreachable = candidates.filter { !reachableSet.contains($0) }
        if !reachable.isEmpty {
            AppLog.info("SNMP alive gateways: \(reachable.joined(separator: ", "))")
        }
        if !unreachable.isEmpty {
            AppLog.info("SNMP unreachable (still try SNMP): \(unreachable.joined(separator: ", "))")
        }
        return reachable + unreachable
    }

    // Ping candidate IPs (alive only; order preserved from candidates)
    func pingCandidateIPs(_ ips: [String]) async -> [String] {
        await reachableSNMPCandidates(ips)
    }
    
    // Quick single-packet ping
    func quickPing(_ ip: String) async -> Bool {
        return await withCheckedContinuation { continuation in
            Task.detached {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/sbin/ping")
                process.arguments = ["-c", "1", "-W", "300", ip]
                
                do {
                    try process.run()
                    process.waitUntilExit()
                    continuation.resume(returning: process.terminationStatus == 0)
                } catch {
                    continuation.resume(returning: false)
                }
            }
        }
    }
    
    /// Cache key uses full CIDR so /23 vs /24 never collide.
    func snmpCacheKey(for networkRange: String) -> String {
        "SNMPCache_\(networkRange)"
    }
    
    func saveCachedSNMPConfig(_ config: SNMPConfig, for networkRange: String) {
        // Never bind another subnet's agent to this range (cleared UI would re-fill with 172.x).
        guard LocalNetworkInfo.isInSameNetwork(config.deviceIP, networkRange) else {
            AppLog.info("SNMP cache skip off-range \(config.deviceIP) for \(networkRange)")
            return
        }
        let cacheData: [String: String] = [
            "deviceIP": config.deviceIP,
            "community": config.community,
            "version": config.version
        ]
        UserDefaults.standard.set(cacheData, forKey: snmpCacheKey(for: networkRange))
        AppLog.info("SNMP cache save \(networkRange) → \(config.deviceIP) community=\(config.community)")
    }
    
    func loadCachedSNMPConfig(for networkRange: String) -> SNMPConfig? {
        guard let cacheData = UserDefaults.standard.dictionary(forKey: snmpCacheKey(for: networkRange)) as? [String: String],
              let deviceIP = cacheData["deviceIP"],
              let community = cacheData["community"],
              let version = cacheData["version"] else {
            return nil
        }
        return SNMPConfig(deviceIP: deviceIP, community: community, version: version, isManual: false)
    }
    
    func clearCachedSNMPConfig(for networkRange: String) {
        UserDefaults.standard.removeObject(forKey: snmpCacheKey(for: networkRange))
    }
    
    /// Legacy helper (prefix only) — kept for any external call sites.
    func getNetworkPrefix(_ networkRange: String) -> String {
        let parts = networkRange.components(separatedBy: "/")
        guard parts.count == 2 else { return networkRange }
        let ipParts = parts[0].components(separatedBy: ".")
        guard ipParts.count >= 3 else { return parts[0] }
        return "\(ipParts[0]).\(ipParts[1]).\(ipParts[2])"
    }
    
    /// First host, last host, last-1, last-2 within `(networkAddress, broadcastAddress)`.
    private func snmpGatewayHostOrder(networkAddress: UInt32, broadcastAddress: UInt32) -> [UInt32] {
        var hosts: [UInt32] = []
        let firstHost = networkAddress &+ 1
        if firstHost < broadcastAddress {
            hosts.append(firstHost)
        }
        for offsetFromBroadcast: UInt32 in 1...3 {
            let host = broadcastAddress &- offsetFromBroadcast
            if host > networkAddress && host < broadcastAddress {
                hosts.append(host)
            }
        }
        return hosts
    }

    private func appendUniqueSNMPHosts(_ hosts: [UInt32], in networkAddress: UInt32, broadcastAddress: UInt32,
                                       to candidates: inout [String], seen: inout Set<String>) {
        for host in hosts where host > networkAddress && host < broadcastAddress {
            let ip = LocalNetworkInfo.uInt32ToIP(host)
            if seen.insert(ip).inserted {
                candidates.append(ip)
            }
        }
    }

    func getSNMPCandidateIPs(from networkRange: String) -> [String] {
        // UInt32 bit ops — avoid signed Int overflow on high octets (e.g. 172.x).
        // Priority: first host, last host, last-1, last-2 (derived from CIDR, not fixed octets).
        let parts = networkRange.components(separatedBy: "/")
        guard parts.count == 2,
              let cidr = Int(parts[1]),
              cidr >= 16, cidr <= 30,
              let base = LocalNetworkInfo.ipToUInt32(parts[0]) else { return [] }

        let hostBits = 32 - cidr
        let mask: UInt32 = hostBits >= 32 ? 0 : ~UInt32(0) << hostBits
        let networkAddress = base & mask
        let broadcastAddress = networkAddress | ~mask

        var candidates: [String] = []
        var seen = Set<String>()
        appendUniqueSNMPHosts(
            snmpGatewayHostOrder(networkAddress: networkAddress, broadcastAddress: broadcastAddress),
            in: networkAddress,
            broadcastAddress: broadcastAddress,
            to: &candidates,
            seen: &seen
        )

        // Wider than /24: first + last host of each /24-aligned slice inside the range
        if hostBits > 8 {
            var sliceNetwork = networkAddress
            while sliceNetwork < broadcastAddress {
                let sliceBroadcast = sliceNetwork &+ 255
                let sliceEnd = min(sliceBroadcast, broadcastAddress)
                let sliceFirstHost = sliceNetwork &+ 1
                let sliceLastHost = sliceEnd &- 1
                appendUniqueSNMPHosts(
                    [sliceFirstHost, sliceLastHost],
                    in: networkAddress,
                    broadcastAddress: broadcastAddress,
                    to: &candidates,
                    seen: &seen
                )
                let next = sliceNetwork &+ 256
                if next <= sliceNetwork { break }
                sliceNetwork = next
            }
        }

        return candidates
    }

    func ipToString(_ ip: Int) -> String {
        LocalNetworkInfo.uInt32ToIP(UInt32(bitPattern: Int32(truncatingIfNeeded: ip)))
    }

    func parseSNMPHostnameTable(_ output: String) -> [String: String] {
        // SNMP hostname parsing removed
        return [:]
    }
    
    func getSNMPDeviceMAC(config: SNMPConfig) async -> String? {
        guard let snmpPath = AppConstants.snmpPaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            return nil
        }
        // Bounded — old waitUntilExit() on ifPhysAddress walk could hang the whole scan UI
        let result = await ProcessRunner.run(
            executable: snmpPath,
            arguments: [
                "-v", config.version,
                "-c", config.community,
                "-t", "2", "-r", "0",
                config.deviceIP,
                AppConstants.ifPhysAddressOID
            ],
            timeout: 12
        )
        guard let output = result?.stdoutString, !output.isEmpty else { return nil }
        AppLog.debug("SNMP ifPhysAddress: \(output.prefix(200))")
        for line in output.components(separatedBy: .newlines) {
            guard line.contains("STRING:") else { continue }
            if let range = line.range(of: #"STRING:\s*([0-9a-fA-F:]+)"#, options: .regularExpression) {
                var macPart = String(line[range])
                    .replacingOccurrences(of: "STRING:", with: "")
                    .trimmingCharacters(in: .whitespaces)
                if macPart.isEmpty || macPart == "0:0:0:0:0:0" { continue }
                if macPart.contains(":") {
                    let parts = macPart.components(separatedBy: ":")
                    if parts.count == 6 {
                        let mac = parts.map { $0.count == 1 ? "0" + $0 : $0 }.joined(separator: ":").uppercased()
                        return mac
                    }
                }
            }
        }
        return nil
    }
    
    func testSNMPConfig(_ config: SNMPConfig) async -> Bool {
        let getPath = AppConstants.snmpGetPaths.first { FileManager.default.fileExists(atPath: $0) }
            ?? AppConstants.snmpPaths
                .map { $0.replacingOccurrences(of: "snmpwalk", with: "snmpget") }
                .first { FileManager.default.fileExists(atPath: $0) }
        
        guard let snmpget = getPath else {
            AppLog.info("SNMP probe: snmpget not found")
            return false
        }

        // Slightly longer when probing a non-local subnet (cross-L3 RTT / ACL delay)
        let remote: Bool = {
            guard let range = scanningSession?.networkRange else { return true }
            return !isLocalNetworkRange(range)
        }()
        let tSec = remote ? "3" : AppConstants.snmpProbeTimeoutSec
        let procTimeout: TimeInterval = remote ? 10 : AppConstants.snmpProbeProcessTimeout
        
        // Prefer sysName then sysDescr — some ACLs differ by OID
        for oid in [AppConstants.sysNameOID, AppConstants.sysDescrOID] {
            let result = await ProcessRunner.run(
                executable: snmpget,
                arguments: [
                    "-v", config.version,
                    "-c", config.community,
                    "-t", tSec,
                    "-r", AppConstants.snmpProbeRetries,
                    config.deviceIP,
                    oid
                ],
                timeout: procTimeout
            )
            if result?.exitCode == 0, let out = result?.stdoutString, !out.isEmpty {
                AppLog.info("SNMP probe ok \(config.deviceIP) community=\(config.community) oid=\(oid)")
                return true
            }
        }
        AppLog.info("SNMP probe fail \(config.deviceIP) community=\(config.community)")
        return false
    }
    
    func getSNMPARPTable(config: SNMPConfig) async -> [String: String]? {
        // Prefer snmpbulkwalk: plain snmpwalk on S5720 often times out after ~30 rows
        // (still on 10.237.144/159) and never reaches 10.237.153.x later in the table.
        let bulk = AppConstants.snmpBulkWalkPaths.first { FileManager.default.fileExists(atPath: $0) }
        let walk = AppConstants.snmpWalkPaths.first { FileManager.default.fileExists(atPath: $0) }
        guard let snmpPath = bulk ?? walk else {
            AppLog.info("SNMP walk: snmpbulkwalk/snmpwalk not found")
            return nil
        }
        let useBulk = (bulk != nil && snmpPath == bulk)

        var arguments = [
            "-v", config.version,
            "-c", config.community,
            "-t", AppConstants.snmpWalkTimeoutSec,
            "-r", AppConstants.snmpWalkRetries
        ]
        if useBulk {
            // 25 max-repetitions — faster full-table fetch on large cores
            arguments += ["-Cr25"]
        }
        arguments += [config.deviceIP, AppConstants.arpTableOID]

        AppLog.info("SNMP \(useBulk ? "bulkwalk" : "walk") \(config.deviceIP) OID=\(AppConstants.arpTableOID)")
        let result = await ProcessRunner.run(
            executable: snmpPath,
            arguments: arguments,
            timeout: AppConstants.snmpWalkOverallTimeout
        )

        guard let result else {
            AppLog.info("SNMP walk: process failed to start")
            return nil
        }

        let output = result.stdoutString
        if !result.stderrString.isEmpty {
            AppLog.info("SNMP walk stderr: \(result.stderrString.prefix(200))")
        }

        // Accept partial tables (timeout mid-walk still yields useful rows)
        guard result.exitCode == 0 || !output.isEmpty else {
            AppLog.info("SNMP walk empty exit=\(result.exitCode)")
            return nil
        }

        let parsed = parseSNMPARPTable(output)
        AppLog.info("SNMP walk parsed \(parsed.count) ARP entries (exit=\(result.exitCode) bulk=\(useBulk))")

        let filtered = filterByCurrentNetwork(parsed)
        if filtered.count != parsed.count {
            AppLog.info("SNMP filter by CIDR: \(parsed.count) → \(filtered.count)")
        }
        // Prefer in-range rows; if none, still return empty (do NOT inject other subnets)
        if filtered.isEmpty {
            AppLog.info("SNMP walk: no ARP rows inside session CIDR (agent may still be listed)")
            return [:]
        }
        return filtered
    }
    
    /// Keep unicast hosts inside the session CIDR (drop network/broadcast).
    func filterByCurrentNetwork(_ arpTable: [String: String]) -> [String: String] {
        guard let networkRange = scanningSession?.networkRange else {
            AppLog.info("SNMP filter: no networkRange, keep all \(arpTable.count)")
            return arpTable
        }
        
        let filtered = arpTable.filter { ip, _ in
            LocalNetworkInfo.isUnicastHostIP(ip, in: networkRange)
        }
        return filtered
    }
    
    func parseSNMPARPTable(_ output: String) -> [String: String] {
        var arpTable: [String: String] = [:]
        let lines = output.components(separatedBy: .newlines)
        
        AppLog.debug("Parsing SNMP output, \(lines.count) lines")
        
        for (lineIndex, line) in lines.enumerated() {
            let trimmedLine = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedLine.isEmpty { continue }
            
            // Format: IP-MIB::ipNetToMediaPhysAddress.<ifIndex>.<ip> = STRING: <mac>
            if line.contains("ipNetToMediaPhysAddress") {
                
                // Extract IP with regex
                let ipPattern = #"ipNetToMediaPhysAddress\.(\d+)\.(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"#
                if let regex = try? NSRegularExpression(pattern: ipPattern),
                   let match = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)) {
                    
                    if let ipRange = Range(match.range(at: 2), in: line) {
                        let ip = String(line[ipRange])
                        
                        // Extract MAC — multiple encodings
                        var mac: String?
                        
                        if line.contains("STRING:") {
                            if let stringPart = line.components(separatedBy: "STRING: ").last?.trimmingCharacters(in: .whitespaces) {
                                // Skip empty MAC entries
                                if stringPart.isEmpty {
                                    AppLog.debug("Skipping empty MAC: \(ip)")
                                    continue
                                }
                                
                                // Colon-separated, possibly missing leading zeros (e.g. "a8:7e:ea:4:18:2")
                                if stringPart.contains(":") {
                                    let components = stringPart.components(separatedBy: ":")
                                    if components.count == 6 && components.allSatisfy({ !$0.isEmpty }) {
                                        mac = components.map { component in
                                            component.count == 1 ? "0\(component)" : component
                                        }.joined(separator: ":").uppercased()
                                    }
                                }
                                // Space-separated hex octets (e.g. "0 1a 2b 3c 4d 5e")
                                else if stringPart.contains(" ") {
                                    let hexComponents = stringPart.components(separatedBy: " ").filter { !$0.isEmpty }
                                    if hexComponents.count == 6 && hexComponents.allSatisfy({ $0.count <= 2 && !$0.isEmpty }) {
                                        mac = hexComponents.map { $0.count == 1 ? "0\($0)" : $0 }.joined(separator: ":").uppercased()
                                    }
                                }
                                // Contiguous hex string (e.g. "001a2b3c4d5e")
                                else if stringPart.count == 12 && stringPart.allSatisfy({ $0.isHexDigit }) {
                                    let chars = Array(stringPart)
                                    mac = stride(from: 0, to: 12, by: 2).map { 
                                        String(chars[$0..<$0+2]) 
                                    }.joined(separator: ":").uppercased()
                                }
                            }
                        }
                        // Hex-STRING format
                        else if line.contains("Hex-STRING:") {
                            if let hexPart = line.components(separatedBy: "Hex-STRING: ").last?.trimmingCharacters(in: .whitespaces) {
                                let hexComponents = hexPart.components(separatedBy: " ").filter { !$0.isEmpty }
                                if hexComponents.count == 6 && hexComponents.allSatisfy({ $0.count <= 2 }) {
                                    mac = hexComponents.map { $0.count == 1 ? "0\($0)" : $0 }.joined(separator: ":").uppercased()
                                }
                            }
                        }
                        
                        if let finalMAC = mac {
                            arpTable[ip] = finalMAC
                            AppLog.debug("Parsed ARP entry: \(ip) -> \(finalMAC)")
                        } else {
                            AppLog.debug("MAC parse failed: \(line)")
                        }
                    }
                } else {
                    AppLog.debug("IP extraction failed: \(line)")
                }
            }
        }
        
        AppLog.debug("SNMP ARP parse done, \(arpTable.count) entries")
        return arpTable
    }
    
}
