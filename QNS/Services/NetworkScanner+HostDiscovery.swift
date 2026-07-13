import Foundation
import Network
import SystemConfiguration

// MARK: - Host Discovery
extension NetworkScanner {
    // Check whether fping is available (cached)
    static var fpingAvailable: Bool?
    func isFpingAvailable() -> Bool {
        if let cached = Self.fpingAvailable {
            return cached
        }
        
        let fpingPaths = AppConstants.fpingPaths
        for path in fpingPaths {
            if FileManager.default.fileExists(atPath: path) {
                Self.fpingAvailable = true
                return true
            }
        }
        
        Self.fpingAvailable = false
        return false
    }
    
    // Batch ping via fping
    func batchPing(_ ips: [String], timeout: String, logLatency: Bool = false) async -> Set<String> {
        guard !ips.isEmpty else { return [] }
        guard let fpingPath = AppConstants.fpingPaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            return []
        }

        let result = await ProcessRunner.run(
            executable: fpingPath,
            arguments: ["-e", "-t", timeout, "-i", "3", "-r", "2", "-b", "0"] + ips,
            timeout: max(30, Double(ips.count) * 0.05 + 15)
        )

        let allOutput = (result?.stdoutString ?? "") + (result?.stderrString ?? "")
        var aliveIPs = Set<String>()
        var latencies: [Double] = []

        for line in allOutput.components(separatedBy: "\n") {
            if line.contains("is alive") {
                let parts = line.components(separatedBy: " ")
                if let ip = parts.first, !ip.isEmpty {
                    aliveIPs.insert(ip)
                }
                if let startIdx = line.firstIndex(of: "("),
                   let endIdx = line.firstIndex(of: ")"),
                   startIdx < endIdx {
                    let content = String(line[line.index(after: startIdx)..<endIdx])
                    if let latency = Double(content.components(separatedBy: " ").first ?? "") {
                        latencies.append(latency)
                    }
                }
            }
        }

        if logLatency, !latencies.isEmpty {
            let sorted = latencies.sorted()
            let trimmed = sorted.count > 2 ? Array(sorted.dropLast(2)) : sorted
            let average = trimmed.reduce(0, +) / Double(trimmed.count)
            let tcpTimeout = max(average * 2, 50.0)
            dynamicTcpTimeout = tcpTimeout / 1000.0
            AppLog.info("fping latency avg=\(String(format: "%.1f", average))ms → TCP timeout \(String(format: "%.0f", tcpTimeout))ms")
        }

        return aliveIPs
    }
    
    func systemPing(_ ip: String) async -> Bool {
        if shouldStop { return false }
        
        // Pick timeout based on whether the scanned range is on-link
        let timeout = await MainActor.run {
            if let networkRange = scanningSession?.networkRange {
                return isLocalNetworkRange(networkRange) ? "30" : "300"
            }
            return "300" // Default 300 ms
        }
        
        return await withCheckedContinuation { continuation in
            Task.detached {
                let task = Process()
                task.executableURL = URL(fileURLWithPath: AppConstants.pingPath)
                task.arguments = ["-c", "1", "-W", timeout, "-n", "-s", "0", ip]  // -s 0 minimum packet size
                task.standardOutput = Pipe()
                task.standardError = Pipe()
                
                do {
                    try task.run()
                    task.waitUntilExit()
                    let success = task.terminationStatus == 0
                    continuation.resume(returning: success)
                } catch {
                    continuation.resume(returning: false)
                }
            }
        }
    }

    struct TCPProbeResult: Sendable {
        let open: Bool
        /// Wall time for the probe attempt (ms). Meaningful mainly when open == true.
        let rttMs: Double
    }

    /// Non-blocking TCP connect with timeout. Crash-safe:
    /// - `poll` instead of `select`/`FD_SET` (high FDs + multi-host port scan)
    /// - resume-once (CheckedContinuation traps on double-resume → SIGTRAP)
    func tcpConnect(ip: String, port: Int) async -> Bool {
        await tcpProbe(ip: ip, port: port).open
    }

    func tcpProbe(ip: String, port: Int, timeout: TimeInterval? = nil) async -> TCPProbeResult {
        if shouldStop { return TCPProbeResult(open: false, rttMs: 0) }
        let timeoutValue = timeout ?? self.dynamicTcpTimeout

        return await withCheckedContinuation { continuation in
            let gate = OnceGate()
            Task.detached {
                let finish: (Bool, Double) -> Void = { ok, ms in
                    gate.runOnce {
                        continuation.resume(returning: TCPProbeResult(open: ok, rttMs: ms))
                    }
                }

                let t0 = DispatchTime.now().uptimeNanoseconds
                let elapsedMs: () -> Double = {
                    let ns = DispatchTime.now().uptimeNanoseconds &- t0
                    return Double(ns) / 1_000_000.0
                }

                let sock = socket(AF_INET, SOCK_STREAM, 0)
                guard sock >= 0 else {
                    finish(false, elapsedMs())
                    return
                }
                defer { close(sock) }

                let flags = fcntl(sock, F_GETFL, 0)
                if flags >= 0 {
                    _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)
                }

                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = UInt16(port).bigEndian
                guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else {
                    finish(false, elapsedMs())
                    return
                }

                let result = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                        connect(sock, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }

                if result == 0 {
                    finish(true, elapsedMs())
                    return
                }
                if errno != EINPROGRESS {
                    finish(false, elapsedMs())
                    return
                }

                var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
                let timeoutMs = max(1, Int32(timeoutValue * 1000.0))
                let pr = poll(&pfd, 1, timeoutMs)
                guard pr > 0, (Int(pfd.revents) & Int(POLLOUT)) != 0 else {
                    finish(false, elapsedMs())
                    return
                }

                var soError: Int32 = 0
                var errorLen = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(sock, SOL_SOCKET, SO_ERROR, &soError, &errorLen)
                finish(soError == 0, elapsedMs())
            }
        }
    }

    // MARK: - TCP discovery validation (scheme A: silent drop, no UI labels)

    /// Probe common ports; return open port → rttMs map.
    func tcpProbeCommonPorts(ip: String) async -> [(port: Int, rttMs: Double)] {
        let ports = AppConstants.commonPorts
        var opens: [(Int, Double)] = []
        await withTaskGroup(of: (Int, TCPProbeResult).self) { group in
            for port in ports {
                group.addTask {
                    (port, await self.tcpProbe(ip: ip, port: port))
                }
            }
            for await (port, r) in group {
                if r.open {
                    opens.append((port, r.rttMs))
                }
            }
        }
        return opens.sorted { $0.0 < $1.0 }
    }

    /// Whether TCP-only evidence is trustworthy enough to list the host.
    /// - Same L2: require a MAC (ARP/neighbor) after the probe.
    /// - Cross L3: reject TUN/proxy fingerprints (canary open, over-broad instant opens).
    /// Failed checks return nil → caller does not insert a row (silent).
    func acceptTCPDiscovery(
        ip: String,
        openPorts: [(port: Int, rttMs: Double)],
        networkRange: String?
    ) async -> (method: String, mac: String?)? {
        guard !openPorts.isEmpty else { return nil }

        // Free confirm: ICMP still wins (and is rarely faked the same way as TCP).
        if await systemPing(ip) {
            let mac = await getMACAddress(for: ip)
            let port = openPorts[0].port
            return ("TCP:\(port)", mac)
        }

        // On-link only when scanning *our* LAN. Do not use isInSameNetwork(ip, range):
        // that only means "ip ∈ CIDR", not L2 adjacency (cross-L3 scans would wrongly require MAC).
        let onLink = networkRange.map { isLocalNetworkRange($0) } ?? false

        if onLink {
            // TCP as clue only: must land a neighbor MAC. Retry once after brief wait
            // (connect often populates the ARP table for real on-link hosts).
            if let mac = await getMACAddress(for: ip) {
                return ("TCP:\(openPorts[0].port)", mac)
            }
            try? await Task.sleep(nanoseconds: 120_000_000)
            invalidateLocalARPCache()
            if let mac = await getMACAddress(for: ip) {
                return ("TCP:\(openPorts[0].port)", mac)
            }
            AppLog.debug("TCP discovery drop (no MAC on-link): \(ip) opens=\(openPorts.map(\.port))")
            return nil
        }

        // Cross-L3: anti-proxy heuristics (scheme A — drop, do not label).
        if await looksLikeLocalTCPIntercept(ip: ip, openPorts: openPorts) {
            AppLog.debug("TCP discovery drop (proxy-like): \(ip) opens=\(openPorts.map(\.port))")
            return nil
        }

        let port = openPorts[0].port
        let mac = await getMACAddress(for: ip)
        return ("TCP:\(port)", mac)
    }

    /// Once per scan: probe high canary ports on a few sample IPs only.
    /// TUN/enhanced mode intercepts by destination at the local stack — if canaries
    /// open on 1–2 random hosts, the whole session's TCP port results are untrusted.
    /// Avoids N×timeout canaries on every host (major slowdown without proxy).
    func ensureTCPEnvironmentAssessed(sampleFrom ips: [String]) async {
        if tcpProbesTrustworthy != nil { return }

        var candidates = Array(ips.prefix(AppConstants.tcpCanarySampleHostCount * 2))
        if candidates.count < AppConstants.tcpCanarySampleHostCount {
            let fromSession = await MainActor.run {
                (self.scanningSession?.scanResults ?? []).map(\.ip)
            }
            for ip in fromSession where !candidates.contains(ip) {
                candidates.append(ip)
                if candidates.count >= AppConstants.tcpCanarySampleHostCount { break }
            }
        }
        let samples = Array(candidates.prefix(AppConstants.tcpCanarySampleHostCount))
        guard !samples.isEmpty else {
            // No hosts to sample — leave nil; density sanitizer still applies per host
            return
        }

        AppLog.info("TCP env assess on \(samples.count) sample IP(s): \(samples.joined(separator: ", "))")
        var canaryHits = 0
        for ip in samples {
            if shouldStop { break }
            // One canary port per sample host is enough for TUN (paints all destinations)
            if await tcpCanaryPortOpen(ip: ip, samples: 1) {
                canaryHits += 1
            }
        }

        // Any sample canary open → local intercept (real hosts almost never serve random high ports)
        let trustworthy = canaryHits == 0
        tcpProbesTrustworthy = trustworthy
        AppLog.info("TCP env assess done trustworthy=\(trustworthy) canaryHits=\(canaryHits)/\(samples.count)")
        if !trustworthy {
            await MainActor.run { self.noteTCPProxyInterference() }
        }
    }

    /// TUN/enhanced-mode fingerprint. Prefers session-level canary assessment;
    /// does not re-canary every host when already assessed.
    func looksLikeLocalTCPIntercept(
        ip: String,
        openPorts: [(port: Int, rttMs: Double)]
    ) async -> Bool {
        if tcpProbesTrustworthy == false { return true }

        let rtts = openPorts.map(\.rttMs)
        let medianRtt = Self.median(rtts) ?? 999

        if openPorts.count >= AppConstants.tcpProxyBroadOpenCount,
           medianRtt < AppConstants.tcpProxyRttMs {
            return true
        }
        if openPorts.count >= AppConstants.commonPorts.count - 1 {
            return true
        }
        if openPorts.count >= 3, medianRtt < AppConstants.tcpProxyRttMs {
            return true
        }

        // Only if not yet assessed: one canary on this IP and cache session result
        if tcpProbesTrustworthy == nil {
            await ensureTCPEnvironmentAssessed(sampleFrom: [ip])
            if tcpProbesTrustworthy == false { return true }
        }

        return false
    }

    /// Random high port(s): real hosts almost never answer; TUN often accepts everything.
    func tcpCanaryPortOpen(ip: String, samples: Int = 1) async -> Bool {
        var tried = Set<Int>()
        for _ in 0..<max(1, samples) {
            var port = Int.random(in: AppConstants.tcpCanaryPortMin...AppConstants.tcpCanaryPortMax)
            var guardN = 0
            while tried.contains(port), guardN < 8 {
                port = Int.random(in: AppConstants.tcpCanaryPortMin...AppConstants.tcpCanaryPortMax)
                guardN += 1
            }
            tried.insert(port)
            if await tcpProbe(ip: ip, port: port).open {
                return true
            }
        }
        return false
    }

    /// After a port-scan pass: drop an entire hit list that looks like proxy painting.
    /// Scheme A — return [] silently (no "suspicious" UI). Keeps sparse real opens.
    func sanitizePortScanHits(
        _ hits: [(port: Int, rttMs: Double)],
        probedCount: Int
    ) -> [Int] {
        guard !hits.isEmpty else { return [] }
        let medianRtt = Self.median(hits.map(\.rttMs)) ?? 999
        let n = hits.count
        let probed = max(probedCount, 1)

        // Absurd density for our top-port list (real hosts are sparse)
        if n >= AppConstants.portScanMaxCredibleOpen {
            AppLog.debug("Port hits dropped: too many opens (\(n))")
            return []
        }
        // Large fraction of probed ports "open" with LAN/loop RTT
        let fraction = Double(n) / Double(probed)
        if fraction >= AppConstants.portScanProxyOpenFraction,
           medianRtt < AppConstants.tcpProxyRttMs {
            AppLog.debug("Port hits dropped: fraction=\(String(format: "%.2f", fraction)) medianRtt=\(String(format: "%.1f", medianRtt))ms")
            return []
        }
        // Many instant opens even if fraction is moderate
        if n >= AppConstants.tcpProxyBroadOpenCount,
           medianRtt < AppConstants.tcpProxyRttMs {
            AppLog.debug("Port hits dropped: broad+fast n=\(n) rtt=\(String(format: "%.1f", medianRtt))ms")
            return []
        }

        return hits.map(\.port).sorted()
    }

    private static func median(_ values: [Double]) -> Double? {
        let s = values.sorted()
        guard !s.isEmpty else { return nil }
        return s[s.count / 2]
    }
}
