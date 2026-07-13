import Foundation

// MARK: - LLMNR (Windows link-local name resolution, UDP 5355)
extension NetworkScanner {
    func queryLLMNRInfo() async {
        let targets = await MainActor.run {
            (sessionManager?.currentSession?.scanResults ?? scanningSession?.scanResults ?? [])
                .filter { HostnameHelpers.isMissing($0.hostname) }
        }
        guard !targets.isEmpty else { return }

        AppLog.info("LLMNR query for \(targets.count) hosts")

        let batchSize = AppConstants.hostnameProbeConcurrency
        for i in stride(from: 0, to: targets.count, by: batchSize) {
            if shouldStop { break }
            let batch = Array(targets[i..<min(i + batchSize, targets.count)])
            await withTaskGroup(of: (String, String?).self) { group in
                for result in batch {
                    group.addTask {
                        let name = await self.queryLLMNRUnicast(ip: result.ip)
                        return (result.ip, name)
                    }
                }
                for await (ip, name) in group {
                    guard let clean = HostnameHelpers.sanitize(name) else { continue }
                    await MainActor.run {
                        if let row = self.sessionManager?.currentSession?.scanResults.first(where: { $0.ip == ip })
                            ?? self.scanningSession?.scanResults.first(where: { $0.ip == ip }),
                           HostnameHelpers.isMissing(row.hostname) {
                            row.hostname = clean
                            AppLog.debug("LLMNR: \(ip) → \(clean)")
                        }
                    }
                }
            }
        }
        await MainActor.run { self.noteResultsChanged() }
    }

    /// Unicast LLMNR PTR reverse-style query to host:5355 (DNS packet format).
    func queryLLMNRUnicast(ip: String) async -> String? {
        let parts = ip.split(separator: ".").map(String.init)
        guard parts.count == 4 else { return nil }
        let reverse = "\(parts[3]).\(parts[2]).\(parts[1]).\(parts[0]).in-addr.arpa"
        guard let query = buildDNSQuery(domain: reverse, queryType: 12) else { return nil }

        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
                guard fd >= 0 else {
                    continuation.resume(returning: nil)
                    return
                }
                defer { close(fd) }

                let t = AppConstants.llmnrTimeout
                let whole = Int(t)
                let usec = Int32((t - Double(whole)) * 1_000_000)
                var timeout = timeval(tv_sec: whole, tv_usec: usec)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = UInt16(5355).bigEndian
                inet_pton(AF_INET, ip, &addr.sin_addr)

                let sent = query.withUnsafeBytes { buf in
                    withUnsafePointer(to: &addr) { ap in
                        ap.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
                            sendto(fd, buf.baseAddress, query.count, 0, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                guard sent > 0 else {
                    continuation.resume(returning: nil)
                    return
                }

                var buffer = [UInt8](repeating: 0, count: 1500)
                let n = recv(fd, &buffer, buffer.count, 0)
                guard n > 12 else {
                    continuation.resume(returning: nil)
                    return
                }
                let data = Data(buffer[0..<n])
                // Reuse DNS response parser (PTR answer)
                let name = self.parseDNSResponse(data)
                continuation.resume(returning: HostnameHelpers.sanitize(name))
            }
        }
    }
}
