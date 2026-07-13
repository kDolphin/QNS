import Foundation
import Network
import SystemConfiguration

// MARK: - Hostname
extension NetworkScanner {
    func queryMDNSInfo() async {
        let ips = await MainActor.run {
            (sessionManager?.currentSession?.scanResults ?? scanningSession?.scanResults ?? [])
                .filter { HostnameHelpers.isMissing($0.hostname) }
                .map(\.ip)
        }
        guard !ips.isEmpty else {
            AppLog.debug("mDNS: nothing missing, skip")
            return
        }
        AppLog.info("mDNS unicast for \(ips.count) hosts")
        await queryMDNSForHosts(ips)
    }
    
    func queryDNSInfo() async {
        let resultsWithoutHostname = await MainActor.run {
            (sessionManager?.currentSession?.scanResults ?? scanningSession?.scanResults ?? [])
                .filter { HostnameHelpers.isMissing($0.hostname) }
        }
        
        if resultsWithoutHostname.isEmpty {
            return
        }
        
        AppLog.info("DNS PTR for \(resultsWithoutHostname.count) hosts")
        
        let batchSize = AppConstants.hostnameProbeConcurrency
        for i in stride(from: 0, to: resultsWithoutHostname.count, by: batchSize) {
            if shouldStop { break }
            
            let endIndex = min(i + batchSize, resultsWithoutHostname.count)
            let batch = Array(resultsWithoutHostname[i..<endIndex])
            
            await withTaskGroup(of: (ScanResult, String?).self) { group in
                for result in batch {
                    group.addTask {
                        let hostname = await self.getDNSHostname(for: result.ip)
                        return (result, HostnameHelpers.sanitize(hostname))
                    }
                }
                
                for await (result, hostname) in group {
                    if let hostname {
                        await MainActor.run {
                            if HostnameHelpers.isMissing(result.hostname) {
                                result.hostname = hostname
                                AppLog.debug("DNS: \(result.ip) → \(hostname)")
                            }
                        }
                    }
                }
            }
        }
    }
    
    func queryHostnameInfo() async {
        let resultsWithoutHostname = await MainActor.run {
            (sessionManager?.currentSession?.scanResults ?? scanningSession?.scanResults ?? [])
                .filter { HostnameHelpers.isMissing($0.hostname) }
        }
        
        if resultsWithoutHostname.isEmpty {
            return
        }
        
        AppLog.info("NetBIOS for \(resultsWithoutHostname.count) hosts")
        
        let batchSize = AppConstants.hostnameProbeConcurrency
        let total = resultsWithoutHostname.count
        for i in stride(from: 0, to: total, by: batchSize) {
            if shouldStop { break }
            
            let endIndex = min(i + batchSize, total)
            let batch = Array(resultsWithoutHostname[i..<endIndex])
            
            await withTaskGroup(of: (ScanResult, String?).self) { group in
                for result in batch {
                    group.addTask {
                        let hostname = await self.getNetBIOSHostname(for: result.ip)
                        return (result, HostnameHelpers.sanitize(hostname))
                    }
                }
                
                for await (result, hostname) in group {
                    // Never write placeholder unknown-hostname — it blocked DNS/LLMNR
                    if let hostname {
                        await MainActor.run {
                            if HostnameHelpers.isMissing(result.hostname) {
                                result.hostname = hostname
                                AppLog.debug("NetBIOS: \(result.ip) → \(hostname)")
                            }
                        }
                    }
                }
            }
        }
    }
    
    // DNS reverse lookup (internal)
    func getDNSHostname(for ip: String) async -> String? {
        // Resolve system DNS server (cached)
        if cachedDNSServer == nil {
            cachedDNSServer = await getSystemDNSServer()
            AppLog.debug("DNS server: \(cachedDNSServer ?? "unavailable")")
        }
        
        guard let dnsServer = cachedDNSServer else {
            AppLog.debug("DNS query failed: no DNS server")
            return nil
        }
        
        // Build reverse lookup name (e.g. 14.55.168.192.in-addr.arpa)
        let parts = ip.split(separator: ".").map(String.init)
        guard parts.count == 4 else { return nil }
        let reverseDomain = "\(parts[3]).\(parts[2]).\(parts[1]).\(parts[0]).in-addr.arpa"
        
        AppLog.debug("DNS query: \(ip) -> \(reverseDomain)")
        
        // Build DNS query packet
        guard let queryData = buildDNSQuery(domain: reverseDomain, queryType: 12) else {
            AppLog.debug("DNS query failed: could not build query packet")
            return nil
        }
        
        // Run socket I/O on a background thread
        return await withCheckedContinuation { continuation in
            Task.detached {
                // Send query
                let socket = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
                guard socket >= 0 else {
                    AppLog.debug("DNS query failed: socket creation failed")
                    continuation.resume(returning: nil)
                    return
                }
                defer { close(socket) }
                
                // Set receive timeout
                let t = AppConstants.dnsPtrTimeout
                let whole = Int(t)
                let usec = Int32((t - Double(whole)) * 1_000_000)
                var timeout = timeval(tv_sec: whole, tv_usec: usec)
                setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                
                // Destination (DNS server:53)
                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = UInt16(53).bigEndian
                inet_pton(AF_INET, dnsServer, &addr.sin_addr)
                
                // Send
                let sent = queryData.withUnsafeBytes { ptr in
                    withUnsafePointer(to: addr) { addrPtr in
                        addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                            sendto(socket, ptr.baseAddress, queryData.count, 0, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                
                guard sent > 0 else {
                    AppLog.debug("DNS query failed: send failed \(ip)")
                    continuation.resume(returning: nil)
                    return
                }
                
                AppLog.debug("DNS query sent: \(ip), waiting for response...")
                
                // Receive response
                var buffer = [UInt8](repeating: 0, count: 512)
                let received = recv(socket, &buffer, buffer.count, 0)
                guard received > 0 else {
                    AppLog.debug("DNS query failed: receive timeout or error \(ip)")
                    continuation.resume(returning: nil)
                    return
                }
                
                AppLog.debug("DNS response received: \(ip), length: \(received)")
                
                // Parse response (synchronous; no await)
                let result = self.parseDNSResponse(Data(buffer.prefix(received)))
                if let result = result {
                    AppLog.debug("DNS parse success: \(ip) -> \(result)")
                } else {
                    AppLog.debug("DNS parse failed: \(ip)")
                }
                continuation.resume(returning: result)
            }
        }
    }
    
    func getSystemDNSServer() async -> String? {
        return await withCheckedContinuation { continuation in
            Task.detached {
                guard let dynamicStore = SCDynamicStoreCreate(nil, "QNS" as CFString, nil, nil) else {
                    AppLog.debug("Failed to create SCDynamicStore")
                    continuation.resume(returning: nil)
                    return
                }
                
                // Walk services and prefer a non-supplemental primary DNS
                let pattern = "State:/Network/Service/.*/DNS" as CFString
                if let serviceKeys = SCDynamicStoreCopyKeyList(dynamicStore, pattern) as? [String] {
                    for key in serviceKeys {
                        if let serviceConfig = SCDynamicStoreCopyValue(dynamicStore, key as CFString) as? [String: Any],
                           let serviceServers = serviceConfig["ServerAddresses"] as? [String],
                           !serviceServers.isEmpty {
                            
                            // Skip supplemental DNS entries
                            let isSupplemental = serviceConfig["SupplementalMatchDomains"] != nil ||
                                               serviceConfig["SupplementalMatchOrders"] != nil
                            
                            if !isSupplemental {
                                let primaryDNS = serviceServers[0]
                                AppLog.debug("Using primary DNS: \(primaryDNS) (service: \(key))")
                                continuation.resume(returning: primaryDNS)
                                return
                            }
                        }
                    }
                }
                
                // Fallback: global DNS configuration
                if let dnsConfig = SCDynamicStoreCopyValue(dynamicStore, "State:/Network/Global/DNS" as CFString) as? [String: Any],
                   let servers = dnsConfig["ServerAddresses"] as? [String],
                   !servers.isEmpty {
                    let dns = servers[0]
                    AppLog.debug("Using global DNS: \(dns)")
                    continuation.resume(returning: dns)
                    return
                }
                
                AppLog.debug("Could not resolve DNS server")
                continuation.resume(returning: nil)
            }
        }
    }
    
    func buildDNSQuery(domain: String, queryType: UInt16) -> Data? {
        var data = Data()
        
        // Transaction ID
        let txID = UInt16.random(in: 1...65535)
        data.append(contentsOf: [UInt8(txID >> 8), UInt8(txID & 0xFF)])
        
        // Flags: standard query
        data.append(contentsOf: [0x01, 0x00])
        
        // Questions: 1
        data.append(contentsOf: [0x00, 0x01])
        
        // Answer RRs: 0
        data.append(contentsOf: [0x00, 0x00])
        
        // Authority RRs: 0
        data.append(contentsOf: [0x00, 0x00])
        
        // Additional RRs: 0
        data.append(contentsOf: [0x00, 0x00])
        
        // Query name
        for label in domain.split(separator: ".") {
            data.append(UInt8(label.count))
            data.append(contentsOf: label.utf8)
        }
        data.append(0x00) // Name terminator
        
        // Query type (PTR = 12)
        data.append(contentsOf: [UInt8(queryType >> 8), UInt8(queryType & 0xFF)])
        
        // Query class (IN = 1)
        data.append(contentsOf: [0x00, 0x01])
        
        return data
    }
    
    func parseDNSResponse(_ data: Data) -> String? {
        AppLog.debug("Parsing DNS response, length: \(data.count)")
        guard data.count > 12 else {
            AppLog.debug("DNS response too short")
            return nil
        }
        
        var offset = 12
        
        // Skip question section
        AppLog.debug("Skipping question section, offset: \(offset)")
        while offset < data.count && data[offset] != 0 {
            let len = Int(data[offset])
            offset += len + 1
        }
        offset += 5 // Skip name terminator, type, and class
        
        AppLog.debug("After question section, offset: \(offset)")
        guard offset < data.count else {
            AppLog.debug("Offset out of range")
            return nil
        }
        
        // Parse answer section
        let answerCount = Int(data[4]) << 8 | Int(data[5])
        AppLog.debug("Answer count: \(answerCount)")
        guard answerCount > 0 else {
            AppLog.debug("No answers")
            return nil
        }
        
        // Skip owner name (may be a compression pointer)
        if data[offset] & 0xC0 == 0xC0 {
            AppLog.debug("Using compression pointer")
            offset += 2
        } else {
            AppLog.debug("Skipping full name")
            while offset < data.count && data[offset] != 0 {
                let len = Int(data[offset])
                offset += len + 1
            }
            offset += 1
        }
        
        AppLog.debug("After name skip, offset: \(offset)")
        
        // Read type, class, TTL, and RDATA length
        guard offset + 10 <= data.count else {
            AppLog.debug("Insufficient data for type/class/TTL/length")
            return nil
        }
        
        // Skip type (2) + class (2) + TTL (4)
        offset += 8
        
        // Read RDATA length (2 bytes)
        let dataLen = Int(data[offset]) << 8 | Int(data[offset + 1])
        offset += 2
        
        AppLog.debug("RDATA length: \(dataLen), offset: \(offset)")
        
        guard offset + dataLen <= data.count else {
            AppLog.debug("RDATA length out of range, need: \(offset + dataLen), have: \(data.count)")
            return nil
        }
        
        // Parse hostname from RDATA
        AppLog.debug("Parsing hostname at offset: \(offset)")
        let result = parseDNSName(data, offset: offset)
        AppLog.debug("Parse result: \(result ?? "nil")")
        
        // Filter invalid results
        if let hostname = result {
            let lowercased = hostname.lowercased()
            
            // Drop reverse-lookup domains
            if lowercased.contains("in-addr.arpa") || lowercased.contains("ip6.arpa") {
                AppLog.debug("Filtered reverse-lookup domain: \(hostname)")
                return nil
            }
            
            // Drop IANA placeholders and reserved/special domains
            let invalidPatterns = [
                "prisoner.iana.org",
                "blackhole",
                "localhost",
                ".invalid",
                ".test",
                "example.com",
                "example.org",
                "example.net"
            ]
            
            for pattern in invalidPatterns {
                if lowercased.contains(pattern) {
                    AppLog.debug("Filtered invalid domain: \(hostname)")
                    return nil
                }
            }
            
            // Strip trailing dot
            var cleanHostname = hostname.hasSuffix(".") ? String(hostname.dropLast()) : hostname
            
            // Strip .local suffix
            if cleanHostname.hasSuffix(".local") {
                cleanHostname = String(cleanHostname.dropLast(6))
            }
            
            return cleanHostname
        }
        
        return nil
    }
    
    func parseDNSName(_ data: Data, offset: Int) -> String? {
        var result = ""
        var currentOffset = offset
        
        while currentOffset < data.count {
            let len = Int(data[currentOffset])
            
            if len == 0 {
                break
            }
            
            // Handle compression pointer
            if len & 0xC0 == 0xC0 {
                let pointer = ((len & 0x3F) << 8) | Int(data[currentOffset + 1])
                if let name = parseDNSName(data, offset: pointer) {
                    result += name
                }
                break
            }
            
            currentOffset += 1
            if currentOffset + len > data.count {
                break
            }
            
            let label = String(data: data.subdata(in: currentOffset..<currentOffset + len), encoding: .utf8) ?? ""
            if !result.isEmpty {
                result += "."
            }
            result += label
            currentOffset += len
        }
        
        return result.isEmpty ? nil : result
    }
    
    func getNetBIOSHostname(for ip: String) async -> String? {
        return await withCheckedContinuation { continuation in
            Task.detached {
                let socket = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
                guard socket >= 0 else {
                    continuation.resume(returning: nil)
                    return
                }
                defer { close(socket) }

                // Single NBSTAT query — dual queries previously doubled worst-case wait (2×2s).
                let timeoutSec = AppConstants.netbiosTimeout
                let whole = Int(timeoutSec)
                let usec = Int32((timeoutSec - Double(whole)) * 1_000_000)
                var timeout = timeval(tv_sec: whole, tv_usec: usec)
                setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

                // NBSTAT / node status (type 0x21) — wildcard name * encoded as CKAAAA…
                let query = Data([
                    0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00,
                    0x00, 0x21, 0x00, 0x01
                ])

                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = UInt16(137).bigEndian
                inet_pton(AF_INET, ip, &addr.sin_addr)

                let sent = query.withUnsafeBytes { bytes in
                    withUnsafePointer(to: addr) { addrPtr in
                        addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                            sendto(socket, bytes.bindMemory(to: UInt8.self).baseAddress, query.count, 0, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                guard sent > 0 else {
                    continuation.resume(returning: nil)
                    return
                }

                var buffer = [UInt8](repeating: 0, count: 1024)
                let received = recv(socket, &buffer, buffer.count, 0)
                if received > 56 {
                    let nameData = Data(buffer[56..<min(72, received)])
                    if let name = String(data: nameData, encoding: .ascii)?
                        .trimmingCharacters(in: .controlCharacters)
                        .trimmingCharacters(in: .whitespaces),
                       !name.isEmpty {
                        AppLog.debug("NetBIOS: \(ip) → \(name)")
                        continuation.resume(returning: name)
                        return
                    }
                }
                continuation.resume(returning: nil)
            }
        }
    }
}
