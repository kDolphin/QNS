import Foundation
import Network

// MARK: - Scan orchestration
extension NetworkScanner {
    func scanWithMethod(_ ips: [String], method: ScanMethod, progressCallback: @escaping (Int) async -> Void) async -> [ScanResult] {
        var results: [ScanResult] = []
        // TCP scans use smaller batches because each IP probes up to 8 ports concurrently
        let batchSize = (method == .tcpAll) ? 10 : maxConcurrentTasks
        var completed = 0
        
        // Ping + fping: host discovery only (MAC deferred globally to avoid per-batch ARP waits on /23)
        if method == .ping && isFpingAvailable() {
            let isLocal = await MainActor.run {
                if let networkRange = scanningSession?.networkRange {
                    return isLocalNetworkRange(networkRange)
                }
                return false
            }
            
            // /23 ~510 hosts: larger batches → fewer process launches (fast)
            let timeout = isLocal ? "50" : "300"
            let fpingBatchSize = ips.count <= 600 ? min(200, max(50, ips.count)) : 128
            AppLog.info("fping discovery: \(ips.count) IPs, batch=\(fpingBatchSize), timeout=\(timeout)ms, local=\(isLocal)")
            
            for i in stride(from: 0, to: ips.count, by: fpingBatchSize) {
                if shouldStop { break }
                
                let endIndex = min(i + fpingBatchSize, ips.count)
                let batch = Array(ips[i..<endIndex])
                
                let aliveIPs = await batchPing(batch, timeout: timeout, logLatency: (i == 0))
                
                // Fast path: append alive hosts immediately (MAC deferred)
                // Never accept network/broadcast even if fping/ARP reports them.
                let rangeHint = await MainActor.run { self.scanningSession?.networkRange }
                var batchResults: [ScanResult] = []
                for ip in batch where aliveIPs.contains(ip) {
                    if let rangeHint, !LocalNetworkInfo.isUnicastHostIP(ip, in: rangeHint) {
                        continue
                    }
                    let result = ScanResult(ip: ip, isAlive: true, method: "FPING", responseTime: 0, macAddress: nil)
                    results.append(result)
                    batchResults.append(result)
                }
                if !batchResults.isEmpty {
                    let toAppend = batchResults
                    await MainActor.run {
                        self.scanningSession?.scanResults.append(contentsOf: toAppend)
                        self.scanningSession?.scanResults.sort {
                            $0.ip.localizedStandardCompare($1.ip) == .orderedAscending
                        }
                        self.noteResultsChanged()
                    }
                }
                completed += batch.count
                await progressCallback(min(completed, ips.count))
            }
            
            return results
        }
        
        // Legacy path: scan IPs one-by-one
        for i in stride(from: 0, to: ips.count, by: batchSize) {
            if shouldStop { break }
            
            let endIndex = min(i + batchSize, ips.count)
            let batch = Array(ips[i..<endIndex])
            
            await withTaskGroup(of: ScanResult?.self) { group in
                for ip in batch {
                    if shouldStop { break }
                    group.addTask {
                        return await self.scanIPWithMethod(ip, method: method)
                    }
                }
                
                for await result in group {
                    if shouldStop { break }
                    
                    if let result = result {
                        results.append(result)
                        // Push result to UI immediately
                        await MainActor.run {
                            self.scanningSession?.scanResults.append(result)
                            self.scanningSession?.scanResults.sort { $0.ip.localizedStandardCompare($1.ip) == .orderedAscending }
                        }
                    }
                    completed += 1
                    await progressCallback(completed)
                }
            }
            
            // Gentle mode: throttle between batches to reduce network load
            if AppConstants.gentleMode && i + batchSize < ips.count {
                try? await Task.sleep(nanoseconds: AppConstants.networkThrottleDelay)
            }
        }
        
        return results
    }
    
    func scanIPWithMethod(_ ip: String, method: ScanMethod) async -> ScanResult? {
        if shouldStop { return nil }
        
        var result: ScanResult?
        
        switch method {
        case .ping:
            if await systemPing(ip) {
                let mac = await getMACAddress(for: ip)
                result = ScanResult(ip: ip, isAlive: true, method: "PING", responseTime: 0, macAddress: mac)
            } else {
                // Ping failed; still try MAC (ICMP may be blocked but ARP table may have an entry)
                if let mac = await getMACAddress(for: ip) {
                    result = ScanResult(ip: ip, isAlive: true, method: "ARP", responseTime: 0, macAddress: mac)
                }
            }
            
        case .tcpAll:
            // TCP is a discovery *clue* only. Scheme A: silent drop if evidence
            // looks like VPN/TUN intercept — never show "suspicious" rows.
            // Session canary (few IPs) — do not re-canary every candidate.
            if tcpProbesTrustworthy == nil {
                await ensureTCPEnvironmentAssessed(sampleFrom: [ip])
            }
            if tcpProbesTrustworthy == false {
                // Still allow ICMP/MAC paths elsewhere; pure TCP discovery is unusable
                break
            }
            let opens = await tcpProbeCommonPorts(ip: ip)
            guard !opens.isEmpty else { break }
            let range = await MainActor.run { self.scanningSession?.networkRange }
            if let accepted = await acceptTCPDiscovery(ip: ip, openPorts: opens, networkRange: range) {
                result = ScanResult(
                    ip: ip,
                    isAlive: true,
                    method: accepted.method,
                    responseTime: 0,
                    macAddress: accepted.mac
                )
            }
        }
        
        return result
    }
    
    func scanNetwork(_ networkRange: String) async {
        await MainActor.run {
            isScanning = true
            scanningSession = sessionManager?.currentSession // Bind to current session
            scanningSession?.scanResults.removeAll()
            scanningSession?.lastScanTime = Date()
            currentTask = ""
            progress = 0.0
            shouldStop = false
            showProxyPortScanWarning = false
            tcpProbesTrustworthy = nil
            invalidateLocalARPCache()
            noteResultsChanged()
        }
        
        await setCurrentTask(String(format: String(localized: "task_scan_range"), networkRange))
        
        let ips = generateIPList(from: networkRange)
        guard !ips.isEmpty else {
            await setCurrentTask(String(localized: "task_error_no_ips"))
            await MainActor.run { isScanning = false }
            return
        }
        
        let isLocal = isLocalNetworkRange(networkRange)
        
        // Local subnet: optimized pipeline
        if isLocal {
            AppLog.debug("Local subnet scan mode")
            
            // 1. Host discovery (fast IP list only)
            await setCurrentTask(String(localized: "task_fast_discovery"))
            _ = await scanWithMethod(ips, method: .ping) { completed in
                await MainActor.run {
                    self.progress = Double(completed) / Double(ips.count) * 0.55
                }
            }
            
            // 2. MAC: local ARP rounds + SNMP ARP in parallel
            await setCurrentTask(String(localized: "task_arp_fill"))
            async let snmpMACComplete: Void = {
                await self.batchQuerySNMPMACs()
            }()
            _ = await resolveMACsAggressively(maxRounds: 3)
            _ = await snmpMACComplete
            // SNMP may have just filled MACs; merge one more local ARP round
            _ = await resolveMACsAggressively(maxRounds: 1)
            await MainActor.run {
                self.progress = 0.7
                self.noteResultsChanged()
            }
            
            // 3. Enrichment — independent work, run in parallel (wall clock ≈ slowest):
            //    - vendor (needs MAC, local OUI mostly free)
            //    - hostname (UDP/DNS/SNMP, no dependency on ports)
            //    - ports (TCP, only needs alive IPs)
            let allIPs = await MainActor.run {
                self.sessionManager?.currentSession?.scanResults.map { $0.ip } ?? []
            }
            await setCurrentTask(String(localized: "task_enrich"))
            AppLog.info("Enrichment parallel: hosts=\(allIPs.count) vendor+hostname+ports")
            await MainActor.run { self.progress = 0.75 }

            async let vendorComplete: Void = self.queryVendorInfo()
            async let hostnameComplete: Void = self.resolveHostnamesAggressively(announceTasks: false)
            async let portsComplete: Void = self.scanAllPortsForAliveHosts(allIPs)

            _ = await (vendorComplete, hostnameComplete, portsComplete)
            await MainActor.run {
                self.progress = 0.95
                self.noteResultsChanged()
            }

            await finishScan()
            return
        }
        
        // Cross-subnet pipeline (fully awaited; no fire-and-forget Task.detached to avoid crashes/state drift)
        AppLog.info("Cross-segment scan mode range=\(networkRange) candidates=\(ips.count)")
        
        var foundIPs = Set<String>()
        var remainingIPs = ips
        let totalSteps = max(ips.count * 2, 1)
        var completedSteps = 0
        
        // Round 1: fast host discovery
        await setCurrentTask(String(localized: "task_fast_discovery"))
        _ = await scanWithMethod(remainingIPs, method: .ping) { completed in
            let step = completed
            completedSteps = step
            await MainActor.run {
                self.progress = Double(step) / Double(totalSteps) * 0.5
            }
        }
        
        // MAC + SNMP (off-link MACs usually require SNMP)
        // Prefer SNMP first so the UI fills from switch ARP quickly; local ARP is a no-op off-link.
        await setCurrentTask(String(localized: "task_snmp"))
        await self.batchQuerySNMPMACs()
        await setCurrentTask(String(localized: "task_arp_fill"))
        _ = await resolveMACsAggressively(maxRounds: 1)
        await MainActor.run {
            self.progress = 0.55
            self.noteResultsChanged()
        }

        let sessionIPs = await MainActor.run {
            Set(self.scanningSession?.scanResults.map(\.ip) ?? [])
        }
        foundIPs.formUnion(sessionIPs)
        remainingIPs = remainingIPs.filter { !foundIPs.contains($0) }

        if shouldStop {
            await finishScan()
            return
        }

        // Round 2: TCP discovery for remainder (capped to avoid 254×ports process storms)
        if !remainingIPs.isEmpty {
            let tcpBudget = min(remainingIPs.count, 64)
            let tcpTargets = Array(remainingIPs.prefix(tcpBudget))
            await setCurrentTask(String(localized: "task_tcp_discover"))
            AppLog.info("TCP discovery targets=\(tcpTargets.count)/\(remainingIPs.count)")
            _ = await scanWithMethod(tcpTargets, method: .tcpAll) { completed in
                let step = ips.count + completed
                completedSteps = step
                await MainActor.run {
                    self.progress = min(0.75, Double(step) / Double(totalSteps))
                }
            }
            // Light MAC refresh only — full SNMP walk already done above
            _ = await resolveMACsAggressively(maxRounds: 1)
        }
        
        if shouldStop {
            await finishScan()
            return
        }
        
        // Enrichment parallel: vendor + hostname + ports (same as local path)
        let allIPs = await MainActor.run {
            (self.scanningSession?.scanResults ?? [])
                .map(\.ip)
                .filter { LocalNetworkInfo.isUnicastHostIP($0, in: networkRange) }
        }
        await MainActor.run { self.progress = 0.8 }
        await setCurrentTask(String(localized: "task_enrich"))
        AppLog.info("Cross-segment enrichment parallel hosts=\(allIPs.count)")

        async let vendorComplete: Void = self.queryVendorInfo()
        async let hostnameComplete: Void = self.resolveHostnamesAggressively(announceTasks: false)
        async let portsComplete: Void = self.scanAllPortsForAliveHosts(allIPs)

        _ = await (vendorComplete, hostnameComplete, portsComplete)
        await MainActor.run {
            self.progress = 0.95
            self.noteResultsChanged()
        }

        await finishScan()
    }

    func finishScan() async {
        let needsMAC = await MainActor.run {
            self.scanningSession?.scanResults.contains { $0.macAddress == nil } ?? false
        }
        if needsMAC {
            _ = await resolveMACsAggressively(maxRounds: 1)
        }
        await MainActor.run {
            isScanning = false
            progress = 1.0
            currentTask = String(localized: "task_scan_done")
            invalidateLocalARPCache()
            flushResultsRevision()
        }
        
        // Persist session data
        sessionManager?.saveSessions()
        
        // Clear task label after a short delay
        try? await Task.sleep(nanoseconds: 2_000_000_000) // 2 seconds
        await MainActor.run {
            currentTask = ""
        }
    }

}
