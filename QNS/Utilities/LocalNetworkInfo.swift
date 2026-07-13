import Foundation

/// Local interface / CIDR helpers (no UI dependency).
enum LocalNetworkInfo {
    static func localIPAddress() -> String {
        var address = "—"
        var ifaddr: UnsafeMutablePointer<ifaddrs>?

        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else {
            return address
        }
        defer { freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let interface = ptr?.pointee {
            defer { ptr = interface.ifa_next }
            let addrFamily = interface.ifa_addr.pointee.sa_family
            guard addrFamily == UInt8(AF_INET) else { continue }
            let name = String(cString: interface.ifa_name)
            guard name == "en0" || name == "en1" || name == "wlan0" else { continue }

            var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            getnameinfo(
                interface.ifa_addr,
                socklen_t(interface.ifa_addr.pointee.sa_len),
                &hostname,
                socklen_t(hostname.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            address = String(cString: hostname)
            break
        }
        return address
    }

    static func localNetworkRange() -> String {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?

        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else {
            return "192.168.1.0/24"
        }
        defer { freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let interface = ptr?.pointee {
            defer { ptr = interface.ifa_next }
            let addrFamily = interface.ifa_addr.pointee.sa_family
            guard addrFamily == UInt8(AF_INET) else { continue }
            let name = String(cString: interface.ifa_name)
            guard name == "en0" || name == "en1" || name == "wlan0" else { continue }
            guard let netmask = interface.ifa_netmask else { break }

            let netmaskAddr = netmask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let mask = netmaskAddr.sin_addr.s_addr
            let cidr = calculateCIDR(from: mask)

            let ipAddr = interface.ifa_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let networkAddr = ipAddr.sin_addr.s_addr & mask
            let networkIP = formatIPAddress(from: networkAddr)
            return "\(networkIP)/\(cidr)"
        }
        return "192.168.1.0/24"
    }

    static func calculateCIDR(from mask: UInt32) -> Int {
        let hostMask = CFSwapInt32HostToBig(mask)
        var cidr = 0
        var temp = hostMask
        while temp & 0x8000_0000 != 0 {
            cidr += 1
            temp <<= 1
        }
        return cidr
    }

    static func formatIPAddress(from addr: UInt32) -> String {
        let ip = CFSwapInt32BigToHost(addr)
        let a = (ip >> 24) & 0xFF
        let b = (ip >> 16) & 0xFF
        let c = (ip >> 8) & 0xFF
        let d = ip & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }

    static func compareIPAddresses(_ ip1: String, _ ip2: String) -> Bool {
        let p1 = ip1.split(separator: ".").compactMap { Int($0) }
        let p2 = ip2.split(separator: ".").compactMap { Int($0) }
        guard p1.count == 4, p2.count == 4 else { return ip1 < ip2 }
        for i in 0..<4 {
            if p1[i] != p2[i] { return p1[i] < p2[i] }
        }
        return false
    }

    static func isInSameNetwork(_ ip: String, _ networkRange: String) -> Bool {
        let parts = networkRange.split(separator: "/")
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              let networkIP = ipToUInt32(String(parts[0])),
              let targetIP = ipToUInt32(ip) else {
            return false
        }
        let mask: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << (32 - prefix)
        return (networkIP & mask) == (targetIP & mask)
    }

    /// True for usable unicast hosts (excludes network & broadcast addresses).
    static func isUnicastHostIP(_ ip: String, in networkRange: String) -> Bool {
        let parts = networkRange.split(separator: "/")
        guard parts.count == 2,
              let prefix = Int(parts[1]), prefix >= 0, prefix <= 32,
              let base = ipToUInt32(String(parts[0])),
              let target = ipToUInt32(ip) else {
            return false
        }
        let hostBits = 32 - prefix
        let mask: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << hostBits
        let network = base & mask
        let broadcast = network | ~mask
        // Point-to-point /31 /32: no classic network/broadcast exclusion
        if prefix >= 31 {
            return (target & mask) == network
        }
        return target > network && target < broadcast
    }

    static func generateIPList(from range: String) -> [String] {
        let components = range.split(separator: "/")
        guard components.count == 2,
              let subnet = Int(components[1]),
              subnet >= 8, subnet <= 30,
              let baseIPInt = ipToUInt32(String(components[0])) else {
            return []
        }

        let hostBits = 32 - subnet
        let mask = UInt32.max << hostBits
        let networkAddress = baseIPInt & mask
        let hostCount = (1 << hostBits) - 2
        guard hostCount > 0 else { return [] }

        var ips: [String] = []
        ips.reserveCapacity(hostCount)
        for i in 1...hostCount {
            let ip = uInt32ToIP(networkAddress + UInt32(i))
            // Belt-and-suspenders: never emit network/broadcast
            if isUnicastHostIP(ip, in: range) {
                ips.append(ip)
            }
        }
        return ips
    }

    static func ipToUInt32(_ ip: String) -> UInt32? {
        let parts = ip.split(separator: ".").compactMap { UInt32($0) }
        guard parts.count == 4 else { return nil }
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    }

    static func uInt32ToIP(_ value: UInt32) -> String {
        let a = (value >> 24) & 0xFF
        let b = (value >> 16) & 0xFF
        let c = (value >> 8) & 0xFF
        let d = value & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }

    /// Best-effort default IPv4 gateway (`route -n get default`).
    static func defaultGateway() -> String? {
        routeGateway(to: "default")
    }

    /// Gateway used to reach a specific host/network (better for L3 scans than default-only).
    static func routeGateway(to destination: String) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/sbin/route")
        process.arguments = ["-n", "get", destination]
        process.standardInput = FileHandle.nullDevice
        let out = Pipe()
        process.standardOutput = out
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return nil
        }
        let text = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("gateway:") {
                let gw = trimmed.dropFirst("gateway:".count).trimmingCharacters(in: .whitespaces)
                // Skip non-IPv4 (link# / utun-only paths without gateway line)
                if !gw.isEmpty, gw.contains("."), !gw.hasPrefix("link") { return gw }
            }
        }
        return nil
    }

}
