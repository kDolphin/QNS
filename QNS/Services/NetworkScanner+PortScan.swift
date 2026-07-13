import Foundation
import Network
import SystemConfiguration

// MARK: - Port Scan
extension NetworkScanner {
    /// Full port scan for one host.
    /// Canary/TUN is assessed once per scan (see `ensureTCPEnvironmentAssessed`), not per IP.
    func scanAllPortsNative(_ ip: String) async {
        await MainActor.run {
            if let result = self.sessionManager?.currentSession?.scanResults.first(where: { $0.ip == ip }) {
                result.isPortScanning = true
                result.openPorts = []
            } else if let result = self.scanningSession?.scanResults.first(where: { $0.ip == ip }) {
                result.isPortScanning = true
                result.openPorts = []
            }
        }

        // Session already decided TCP is painted by local proxy — skip work
        if tcpProbesTrustworthy == false {
            await finishPortScan(ip: ip, ports: [])
            return
        }

        let maxConcurrent = AppConstants.portScanPortConcurrency
        var openPorts: [Int] = []

        func publish() async {
            let snapshot = openPorts.sorted()
            await MainActor.run {
                if let result = self.sessionManager?.currentSession?.scanResults.first(where: { $0.ip == ip }) {
                    result.openPorts = snapshot
                } else if let result = self.scanningSession?.scanResults.first(where: { $0.ip == ip }) {
                    result.openPorts = snapshot
                }
            }
        }

        let topPorts = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
            1723, 3306, 3389, 5432, 5900, 8080, 8443, 8888, 9090, 1433, 1521,
            3000, 5000, 6000, 7000, 8000, 9000, 10000, 20, 69, 79, 88, 106,
            109, 119, 137, 138, 389, 427, 465, 514, 515, 543, 544, 548, 554,
            587, 631, 646, 873, 990, 1025, 1026, 1027, 1028, 1029, 1110,
            1720, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3001, 3128, 3268,
            3269, 3690, 4333, 5009, 5051, 5060, 5101, 5190, 5357, 5631, 5666,
            5800, 5901, 6001, 6646, 7070, 8001, 8008, 8009, 8081, 9001, 9100,
            9999, 32768, 32771, 18789
        ]

        let rawTop = await probePortsWithRTT(ip: ip, ports: topPorts, maxConcurrent: maxConcurrent)
        openPorts = sanitizePortScanHits(rawTop, probedCount: topPorts.count)

        // Density-only safety net (no per-host canary). If list looks like proxy paint,
        // empty ports and mark session untrusted for remaining hosts.
        if openPorts.isEmpty, !rawTop.isEmpty {
            AppLog.info("Port scan \(ip): discarded \(rawTop.count) proxy-like opens")
            tcpProbesTrustworthy = false
            await MainActor.run { self.noteTCPProxyInterference() }
            await finishPortScan(ip: ip, ports: [])
            return
        }

        if !openPorts.isEmpty {
            await publish()
        }

        // Adjacent ports only when the first pass looks sparse/real
        if !shouldStop, tcpProbesTrustworthy != false, !openPorts.isEmpty, openPorts.count <= 8 {
            var adjacent = Set<Int>()
            let topSet = Set(topPorts)
            let known = Set(openPorts)
            for port in openPorts {
                for offset in -5...5 {
                    let p = port + offset
                    if p > 0, p <= 65535, !topSet.contains(p), !known.contains(p) {
                        adjacent.insert(p)
                    }
                }
            }
            if !adjacent.isEmpty {
                let rawAdj = await probePortsWithRTT(
                    ip: ip,
                    ports: Array(adjacent).sorted(),
                    maxConcurrent: maxConcurrent
                )
                let adjTrusted = sanitizePortScanHits(rawAdj, probedCount: max(adjacent.count, 1))
                if !adjTrusted.isEmpty, adjTrusted.count <= 10 {
                    var merged = Set(openPorts).union(adjTrusted)
                    if merged.count <= AppConstants.portScanMaxCredibleOpen {
                        openPorts = Array(merged).sorted()
                        await publish()
                    }
                }
            }
        }

        await finishPortScan(ip: ip, ports: openPorts.sorted())
    }

    private func finishPortScan(ip: String, ports: [Int]) async {
        await MainActor.run {
            if let result = self.sessionManager?.currentSession?.scanResults.first(where: { $0.ip == ip }) {
                result.isPortScanning = false
                result.openPorts = ports
            } else if let result = self.scanningSession?.scanResults.first(where: { $0.ip == ip }) {
                result.isPortScanning = false
                result.openPorts = ports
            }
            self.noteResultsChanged()
        }
    }

    /// Probe ports; return open hits with RTT for sanitizer.
    private func probePortsWithRTT(
        ip: String,
        ports: [Int],
        maxConcurrent: Int
    ) async -> [(port: Int, rttMs: Double)] {
        var open: [(Int, Double)] = []
        let batchSize = max(1, maxConcurrent)
        for i in stride(from: 0, to: ports.count, by: batchSize) {
            if shouldStop { break }
            if tcpProbesTrustworthy == false { break }
            let batch = Array(ports[i..<min(i + batchSize, ports.count)])
            await withTaskGroup(of: (Int, TCPProbeResult).self) { group in
                for port in batch {
                    group.addTask {
                        (port, await self.tcpProbe(ip: ip, port: port))
                    }
                }
                for await (port, r) in group {
                    if r.open {
                        open.append((port, r.rttMs))
                    }
                }
            }
        }
        return open.map { (port: $0.0, rttMs: $0.1) }
    }

    /// Port-scan many hosts with limited host-level concurrency.
    func scanAllPortsForAliveHosts(_ ips: [String], hostConcurrency: Int = AppConstants.portScanHostConcurrency) async {
        guard !ips.isEmpty else { return }
        let limit = max(1, hostConcurrency)

        // One assessment for the whole session — 2–3 IPs, not every host
        await ensureTCPEnvironmentAssessed(sampleFrom: ips)

        if tcpProbesTrustworthy == false {
            AppLog.info("Port scan skipped for all \(ips.count) hosts (session TCP untrusted)")
            await MainActor.run {
                for ip in ips {
                    if let result = self.sessionManager?.currentSession?.scanResults.first(where: { $0.ip == ip })
                        ?? self.scanningSession?.scanResults.first(where: { $0.ip == ip }) {
                        result.isPortScanning = false
                        result.openPorts = []
                    }
                }
                self.noteResultsChanged()
            }
            return
        }

        AppLog.info("Port scan hosts=\(ips.count) concurrency=\(limit) tcpTrusted=\(String(describing: tcpProbesTrustworthy))")

        for start in stride(from: 0, to: ips.count, by: limit) {
            if shouldStop { break }
            if tcpProbesTrustworthy == false { break }
            let end = min(start + limit, ips.count)
            let chunk = Array(ips[start..<end])
            await withTaskGroup(of: Void.self) { group in
                for ip in chunk {
                    group.addTask {
                        await self.scanAllPortsNative(ip)
                    }
                }
            }
        }
        await MainActor.run { self.noteResultsChanged() }
    }
}
