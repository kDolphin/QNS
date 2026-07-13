import Foundation
import Network

// MARK: - mDNS
extension NetworkScanner {
    
    /// Run mDNS unicast queries for the given IP list
    func queryMDNSForHosts(_ ips: [String]) async {
        let batchSize = AppConstants.hostnameProbeConcurrency
        var completed = 0
        
        for i in stride(from: 0, to: ips.count, by: batchSize) {
            if shouldStop { break }
            
            let endIndex = min(i + batchSize, ips.count)
            let batch = Array(ips[i..<endIndex])
            
            await withTaskGroup(of: (String, String?).self) { group in
                for ip in batch {
                    if shouldStop { break }
                    group.addTask {
                        let mdnsName = await self.queryMDNSUnicast(ip: ip)
                        return (ip, mdnsName)
                    }
                }
                
                for await (ip, mdnsName) in group {
                    if shouldStop { break }
                    
                    if let clean = HostnameHelpers.sanitize(mdnsName) {
                        await MainActor.run {
                            if let result = self.sessionManager?.currentSession?.scanResults.first(where: { $0.ip == ip })
                                ?? self.scanningSession?.scanResults.first(where: { $0.ip == ip }) {
                                if HostnameHelpers.isMissing(result.hostname) {
                                    result.hostname = clean
                                    AppLog.debug("mDNS: \(ip) → \(clean)")
                                }
                            }
                        }
                    }
                    
                    completed += 1
                    if completed % 20 == 0 || completed == ips.count {
                        await MainActor.run { self.noteResultsChanged() }
                    }
                }
            }
        }
        
        await MainActor.run {
            sessionManager?.saveSessions()
        }
    }
    
    /// Send a unicast mDNS PTR reverse lookup to a single IP
    func queryMDNSUnicast(ip: String) async -> String? {
        let mdnsPort: UInt16 = 5353
        let timeout = AppConstants.mdnsUnicastTimeout
        
        guard let queryData = buildMDNSQuery(for: ip) else {
            return nil
        }
        
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var socketFD: Int32 = -1
                var result: String?
                
                defer {
                    if socketFD >= 0 {
                        close(socketFD)
                    }
                    continuation.resume(returning: result)
                }
                
                socketFD = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
                guard socketFD >= 0 else { return }
                
                let whole = Int(timeout)
                let usec = Int32((timeout - Double(whole)) * 1_000_000)
                var tv = timeval(tv_sec: whole, tv_usec: usec)
                setsockopt(socketFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                
                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = mdnsPort.bigEndian
                inet_pton(AF_INET, ip, &addr.sin_addr)
                
                let sent = queryData.withUnsafeBytes { buffer in
                    withUnsafePointer(to: addr) { addrPtr in
                        addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                            sendto(socketFD, buffer.baseAddress, buffer.count, 0, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                guard sent > 0 else { return }
                
                var responseBuffer = [UInt8](repeating: 0, count: 512)
                let received = recv(socketFD, &responseBuffer, responseBuffer.count, 0)
                if received > 0 {
                    result = self.parseMDNSResponse(Data(responseBuffer[0..<received]))
                }
            }
        }
    }
    
    /// Build an mDNS PTR query packet
    func buildMDNSQuery(for ip: String) -> Data? {
        var data = Data()
        
        // DNS Header
        data.append(contentsOf: [0x00, 0x00]) // Transaction ID
        data.append(contentsOf: [0x00, 0x00]) // Flags (standard query)
        data.append(contentsOf: [0x00, 0x01]) // Questions: 1
        data.append(contentsOf: [0x00, 0x00]) // Answer RRs: 0
        data.append(contentsOf: [0x00, 0x00]) // Authority RRs: 0
        data.append(contentsOf: [0x00, 0x00]) // Additional RRs: 0
        
        // Build reverse lookup name (e.g. 2.55.168.192.in-addr.arpa)
        let parts = ip.split(separator: ".").reversed()
        for part in parts {
            let label = String(part)
            data.append(UInt8(label.count))
            data.append(contentsOf: label.utf8)
        }
        
        // Append "in-addr.arpa"
        data.append(7) // "in-addr" label length
        data.append(contentsOf: "in-addr".utf8)
        data.append(4) // "arpa" label length
        data.append(contentsOf: "arpa".utf8)
        data.append(0) // Name terminator
        
        // Query Type: PTR (12)
        data.append(contentsOf: [0x00, 0x0C])
        // Query Class: IN (1)
        data.append(contentsOf: [0x00, 0x01])
        
        return data
    }
    
    /// Parse an mDNS response packet
    func parseMDNSResponse(_ data: Data) -> String? {
        guard data.count > 12 else { return nil }
        
        // Must be a response (not a query)
        let flags = UInt16(data[2]) << 8 | UInt16(data[3])
        guard (flags & 0x8000) != 0 else { return nil } // QR bit must be 1
        
        // Answer count
        let answerCount = Int(UInt16(data[6]) << 8 | UInt16(data[7]))
        guard answerCount > 0 else { return nil }
        
        // Skip question section
        var offset = 12
        while offset < data.count && data[offset] != 0 {
            let labelLen = Int(data[offset])
            offset += labelLen + 1
        }
        offset += 5 // Skip name terminator, type, and class
        
        // Parse answer section
        if offset < data.count {
            // Skip owner name (may be a compression pointer)
            if data[offset] & 0xC0 == 0xC0 {
                offset += 2
            } else {
                while offset < data.count && data[offset] != 0 {
                    let labelLen = Int(data[offset])
                    offset += labelLen + 1
                }
                offset += 1
            }
            
            // Skip type, class, and TTL
            offset += 8
            
            // Read RDATA length
            guard offset + 2 <= data.count else { return nil }
            let dataLen = Int(UInt16(data[offset]) << 8 | UInt16(data[offset + 1]))
            offset += 2
            
            // Read hostname from RDATA
            guard offset + dataLen <= data.count else { return nil }
            if let hostname = parseDNSName(data, offset: offset) {
                // Strip .local suffix
                var cleanHostname = hostname
                if cleanHostname.hasSuffix(".local") {
                    cleanHostname = String(cleanHostname.dropLast(6))
                }
                // Strip trailing dot
                if cleanHostname.hasSuffix(".") {
                    cleanHostname = String(cleanHostname.dropLast())
                }
                return cleanHostname
            }
            return nil
        }
        
        return nil
    }
    
    /// Parse a DNS name (supports compression pointers)

}
