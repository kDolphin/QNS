import Foundation
import Network
import Darwin

// MARK: - Unified hostname resolution pipeline
extension NetworkScanner {
    /// Fast + exhaustive hostname fill. Never writes placeholder strings mid-pipeline
    /// (so later protocols can still try). UI shows localized "unknown" only when nil.
    ///
    /// Strategy (wall-clock, not sum of protocols):
    /// - Wave 1 (parallel): mDNS + LLMNR + DNS PTR + Bonjour browse — independent UDP/DNS paths
    /// - Wave 2: NetBIOS only for still-missing (Windows legacy, port 137)
    /// - Wave 3: SNMP sysName for still-missing
    /// - `announceTasks`: when false (running under enrichment parallel with ports/vendor),
    ///   skip bottom-bar task strings so the parent owns status text.
    func resolveHostnamesAggressively(announceTasks: Bool = true) async {
        if announceTasks {
            await setCurrentTask(String(localized: "task_hostname"))
        }
        AppLog.info("Hostname resolve start")

        // Wave 1 — parallel fast paths (wall time ≈ slowest of the four)
        if announceTasks {
            await setCurrentTask(String(localized: "task_hostname_fast"))
        }
        async let mdns: Void = queryMDNSInfo()
        async let llmnr: Void = queryLLMNRInfo()
        async let dns: Void = queryDNSInfo()
        async let browse: Void = queryMDNSServiceBrowse()
        _ = await (mdns, llmnr, dns, browse)
        await MainActor.run { self.noteResultsChanged() }

        if shouldStop {
            if announceTasks { await setCurrentTask("") }
            return
        }

        // Wave 2 — NetBIOS only for hosts still unnamed
        let needNetBIOS = await MainActor.run {
            (sessionManager?.currentSession?.scanResults ?? scanningSession?.scanResults ?? [])
                .contains { HostnameHelpers.isMissing($0.hostname) }
        }
        if needNetBIOS {
            if announceTasks {
                await setCurrentTask(String(localized: "task_hostname_netbios"))
            }
            await queryHostnameInfo()
            await MainActor.run { self.noteResultsChanged() }
        }

        if shouldStop {
            if announceTasks { await setCurrentTask("") }
            return
        }

        // Wave 3 — SNMP sysName for remaining
        let needSNMP = await MainActor.run {
            (sessionManager?.currentSession?.scanResults ?? scanningSession?.scanResults ?? [])
                .contains { HostnameHelpers.isMissing($0.hostname) }
        }
        if needSNMP {
            if announceTasks {
                await setCurrentTask(String(localized: "task_hostname_snmp"))
            }
            await querySNMPSysNames()
        }

        await MainActor.run {
            self.noteResultsChanged()
            self.sessionManager?.saveSessions()
        }
        let missing = await MainActor.run {
            (self.sessionManager?.currentSession?.scanResults ?? [])
                .filter { HostnameHelpers.isMissing($0.hostname) }.count
        }
        AppLog.info("Hostname resolve done, still missing=\(missing)")
        if announceTasks {
            await setCurrentTask("")
        }
    }

    /// Browse common Bonjour types and attach service instance names to matching IPs.
    func queryMDNSServiceBrowse() async {
        let types = [
            "_http._tcp",
            "_https._tcp",
            "_smb._tcp",
            "_ssh._tcp",
            "_afpovertcp._tcp",
            "_airplay._tcp",
            "_raop._tcp",
            "_printer._tcp",
            "_ipp._tcp",
            "_ipps._tcp",
            "_googlecast._tcp",
            "_companion-link._tcp"
        ]

        AppLog.info("mDNS service browse types=\(types.count)")

        var nameToIPs: [String: Set<String>] = [:]
        await withTaskGroup(of: [String: Set<String>].self) { group in
            for type in types {
                group.addTask {
                    await self.browseBonjour(type: type, duration: AppConstants.bonjourBrowseDuration)
                }
            }
            for await found in group {
                for (name, ips) in found {
                    nameToIPs[name, default: []].formUnion(ips)
                }
            }
        }

        guard !nameToIPs.isEmpty else {
            AppLog.info("mDNS browse: no services")
            return
        }

        var ipToName: [String: String] = [:]
        for (name, ips) in nameToIPs {
            let clean = HostnameHelpers.sanitize(name) ?? name
            for ip in ips where !ip.isEmpty {
                if ipToName[ip] == nil {
                    ipToName[ip] = clean
                }
            }
        }
        let mapping = ipToName

        await MainActor.run {
            let rows = self.sessionManager?.currentSession?.scanResults
                ?? self.scanningSession?.scanResults
                ?? []
            var n = 0
            for row in rows where HostnameHelpers.isMissing(row.hostname) {
                if let name = mapping[row.ip] {
                    row.hostname = name
                    n += 1
                }
            }
            if n > 0 {
                self.noteResultsChanged()
                AppLog.info("mDNS browse filled \(n) hostnames")
            }
        }
    }

    /// Browse one Bonjour type, then resolve instance names to IPv4 via getaddrinfo (parallel).
    private func browseBonjour(type: String, duration: TimeInterval) async -> [String: Set<String>] {
        let names = await collectBonjourServiceNames(type: type, duration: duration)
        guard !names.isEmpty else { return [:] }

        var result: [String: Set<String>] = [:]
        await withTaskGroup(of: (String, Set<String>).self) { group in
            for name in names {
                group.addTask {
                    let ips = await self.resolveLocalHostname(name)
                    return (name, ips)
                }
            }
            for await (name, ips) in group {
                if !ips.isEmpty {
                    result[name] = ips
                }
            }
        }
        return result
    }

    private func collectBonjourServiceNames(type: String, duration: TimeInterval) async -> [String] {
        await withCheckedContinuation { (continuation: CheckedContinuation<[String], Never>) in
            let descriptor = NWBrowser.Descriptor.bonjour(type: type, domain: "local.")
            let parameters = NWParameters.tcp
            parameters.includePeerToPeer = true
            let browser = NWBrowser(for: descriptor, using: parameters)
            let box = ThreadSafeStringSet()
            let gate = OnceGate()

            browser.stateUpdateHandler = { _ in }
            browser.browseResultsChangedHandler = { results, _ in
                for item in results {
                    if case .service(let name, _, _, _) = item.endpoint {
                        box.insert(name)
                    }
                }
            }
            browser.start(queue: .global(qos: .utility))
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + duration) {
                browser.cancel()
                gate.runOnce {
                    continuation.resume(returning: box.snapshot())
                }
            }
        }
    }

    /// Resolve `Name.local` (and bare Name) to IPv4 addresses.
    private func resolveLocalHostname(_ name: String) async -> Set<String> {
        let candidates = [
            name.hasSuffix(".local") ? name : "\(name).local",
            name
        ]
        return await withCheckedContinuation { (continuation: CheckedContinuation<Set<String>, Never>) in
            DispatchQueue.global(qos: .utility).async {
                var ips = Set<String>()
                for host in candidates {
                    var hints = addrinfo(
                        ai_flags: AI_ADDRCONFIG,
                        ai_family: AF_INET,
                        ai_socktype: SOCK_STREAM,
                        ai_protocol: 0,
                        ai_addrlen: 0,
                        ai_canonname: nil,
                        ai_addr: nil,
                        ai_next: nil
                    )
                    var info: UnsafeMutablePointer<addrinfo>?
                    let rc = getaddrinfo(host, nil, &hints, &info)
                    guard rc == 0, let first = info else { continue }
                    defer { freeaddrinfo(first) }
                    var ptr: UnsafeMutablePointer<addrinfo>? = first
                    while let ai = ptr {
                        if ai.pointee.ai_family == AF_INET, let sa = ai.pointee.ai_addr {
                            var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                            if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                                ips.insert(String(cString: buf))
                            }
                        }
                        ptr = ai.pointee.ai_next
                    }
                    if !ips.isEmpty { break }
                }
                continuation.resume(returning: ips)
            }
        }
    }

    /// Try SNMP sysName.0 for hosts still missing a name.
    func querySNMPSysNames() async {
        let targets = await MainActor.run {
            (sessionManager?.currentSession?.scanResults ?? scanningSession?.scanResults ?? [])
                .filter { HostnameHelpers.isMissing($0.hostname) }
                .map(\.ip)
        }
        guard !targets.isEmpty else { return }

        // Build community list: last-good + session + defaults
        var communities = AppConstants.snmpCommunities
        if let last = loadLastGoodSNMPAgent() {
            communities.insert(last.community, at: 0)
        }
        if let c = scanningSession?.snmpConfig?.community {
            communities.insert(c, at: 0)
        }
        var seenC = Set<String>()
        communities = communities.filter { seenC.insert($0).inserted }

        guard let snmpget = AppConstants.snmpGetPaths.first(where: { FileManager.default.fileExists(atPath: $0) })
                ?? AppConstants.snmpPaths.map({ $0.replacingOccurrences(of: "snmpwalk", with: "snmpget") })
                .first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            return
        }

        AppLog.info("SNMP sysName for \(targets.count) hosts, communities=\(communities.prefix(3))")

        // Cap work for speed: only try first community that worked on agent, else first two
        let tryCommunities = Array(communities.prefix(2))
        let batchSize = AppConstants.hostnameProbeConcurrency
        var filled = 0

        for i in stride(from: 0, to: targets.count, by: batchSize) {
            if shouldStop { break }
            let batch = Array(targets[i..<min(i + batchSize, targets.count)])
            let batchHits: Int = await withTaskGroup(of: (String, String?).self) { group in
                for ip in batch {
                    group.addTask {
                        for c in tryCommunities {
                            let r = await ProcessRunner.run(
                                executable: snmpget,
                                arguments: [
                                    "-v", "2c", "-c", c,
                                    "-t", "1", "-r", "0",
                                    ip, AppConstants.sysNameOID
                                ],
                                timeout: 3
                            )
                            if r?.exitCode == 0, let out = r?.stdoutString {
                                if let name = Self.parseSNMPStringValue(out) {
                                    return (ip, name)
                                }
                            }
                        }
                        return (ip, nil)
                    }
                }
                var hits = 0
                for await (ip, name) in group {
                    guard let clean = HostnameHelpers.sanitize(name) else { continue }
                    let applied = await MainActor.run { () -> Bool in
                        if let row = self.sessionManager?.currentSession?.scanResults.first(where: { $0.ip == ip })
                            ?? self.scanningSession?.scanResults.first(where: { $0.ip == ip }),
                           HostnameHelpers.isMissing(row.hostname) {
                            row.hostname = clean
                            return true
                        }
                        return false
                    }
                    if applied { hits += 1 }
                }
                return hits
            }
            filled += batchHits
        }
        if filled > 0 {
            AppLog.info("SNMP sysName filled \(filled)")
            await MainActor.run { self.noteResultsChanged() }
        }
    }

    static func parseSNMPStringValue(_ output: String) -> String? {
        // SNMPv2-MIB::sysName.0 = STRING: Wehotel_Core
        if let r = output.range(of: #"STRING:\s*(.+)$"#, options: .regularExpression) {
            var s = String(output[r])
            s = s.replacingOccurrences(of: "STRING:", with: "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            // strip quotes
            if s.hasPrefix("\"") && s.hasSuffix("\"") && s.count >= 2 {
                s = String(s.dropFirst().dropLast())
            }
            return HostnameHelpers.sanitize(s)
        }
        return nil
    }
}

// MARK: - Thread-safe helpers (Sendable for NWBrowser handlers)
private final class ThreadSafeStringSet: @unchecked Sendable {
    private let lock = NSLock()
    private var storage = Set<String>()
    func insert(_ value: String) {
        lock.lock(); storage.insert(value); lock.unlock()
    }
    func snapshot() -> [String] {
        lock.lock(); defer { lock.unlock() }
        return Array(storage)
    }
}
