import Foundation

/// Local ARP / neighbor table reader.
///
/// Strategy (fast + exhaustive):
/// 1. Prefer one full-table dump (not per-IP storms)
/// 2. Read Process pipes concurrently (avoid pipe-buffer deadlock on large /23 tables)
/// 3. Fall back to temp-file capture
/// 4. Optional in-process sysctl dump (works when Process is restricted)
enum ARPTable {
    private static let lock = NSLock()
    private static var memo: [String: String]?
    private static var memoAt: Date?
    private static let memoTTL: TimeInterval = 1.5

    static func invalidateMemo() {
        lock.lock()
        memo = nil
        memoAt = nil
        lock.unlock()
    }

    /// ip → MAC (AA:BB:CC:DD:EE:FF). Never returns a stale empty memo if a later load succeeds.
    static func load(force: Bool = false) -> [String: String] {
        lock.lock()
        if !force,
           let memo,
           let memoAt,
           Date().timeIntervalSince(memoAt) < memoTTL,
           !memo.isEmpty {
            let copy = memo
            lock.unlock()
            return copy
        }
        lock.unlock()

        var best: [String: String] = [:]

        // 1) sysctl (in-process) — no child process policy issues
        let sys = loadViaSysctl()
        if sys.count > best.count { best = sys }

        // 2) Process dumps with concurrent pipe drain
        for args in [["-a"], ["-an"], ["-a", "-n"]] {
            if let table = runARP(arguments: args), table.count > best.count {
                best = table
            }
        }

        // 3) File capture (avoids pipe entirely)
        if let table = runARPToTempFile(), table.count > best.count {
            best = table
        }

        lock.lock()
        if !best.isEmpty || memo == nil {
            memo = best
            memoAt = Date()
        }
        let result = (!best.isEmpty ? best : (memo ?? [:]))
        lock.unlock()

        AppLog.info("ARPTable.load → \(result.count) entries (sysctl=\(sys.count), force=\(force))")
        return result
    }

    static func lookup(_ ip: String) -> String? {
        if let mac = load(force: false)[ip] { return mac }
        if let table = runARP(arguments: ["-n", ip]), let mac = table[ip] { return mac }
        if let table = runARP(arguments: [ip]), let mac = table[ip] { return mac }
        return nil
    }

    /// MAC of local IPv4 addresses via `ifconfig` (Process often allowed even when `arp` is empty).
    static func localInterfaceMACs() -> [String: String] {
        var map: [String: String] = [:]
        let ifaces = ["en0", "en1", "en2", "en3", "en4", "en5", "en6", "bridge0"]
        for iface in ifaces {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/sbin/ifconfig")
            process.arguments = [iface]
            process.standardInput = FileHandle.nullDevice
            let out = Pipe()
            process.standardOutput = out
            process.standardError = FileHandle.nullDevice
            do {
                try process.run()
                process.waitUntilExit()
            } catch {
                continue
            }
            let text = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            guard !text.isEmpty else { continue }

            var ether: String?
            var inet: String?
            for line in text.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("ether ") {
                    let mac = trimmed.dropFirst(6).trimmingCharacters(in: .whitespaces)
                    ether = normalizeMAC(String(mac))
                }
                if trimmed.hasPrefix("inet ") {
                    let parts = trimmed.split(separator: " ")
                    if parts.count >= 2 {
                        inet = String(parts[1])
                    }
                }
            }
            if let inet, let ether {
                map[inet] = ether
            }
        }
        if !map.isEmpty {
            AppLog.info("localInterfaceMACs → \(map)")
        }
        return map
    }

    // MARK: - Process helpers (concurrent drain)

    private static func runARP(arguments: [String]) -> [String: String]? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: AppConstants.arpPath)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.environment = ProcessInfo.processInfo.environment

        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err

        let outHandle = out.fileHandleForReading
        let errHandle = err.fileHandleForReading
        let dataLock = NSLock()
        var outData = Data()
        var errData = Data()

        outHandle.readabilityHandler = { h in
            let chunk = h.availableData
            if chunk.isEmpty {
                h.readabilityHandler = nil
            } else {
                dataLock.lock(); outData.append(chunk); dataLock.unlock()
            }
        }
        errHandle.readabilityHandler = { h in
            let chunk = h.availableData
            if chunk.isEmpty {
                h.readabilityHandler = nil
            } else {
                dataLock.lock(); errData.append(chunk); dataLock.unlock()
            }
        }

        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            outHandle.readabilityHandler = nil
            errHandle.readabilityHandler = nil
            AppLog.error("arp launch failed: \(error.localizedDescription)")
            return nil
        }

        // Final drain
        Thread.sleep(forTimeInterval: 0.02)
        outHandle.readabilityHandler = nil
        errHandle.readabilityHandler = nil
        dataLock.lock()
        outData.append(outHandle.readDataToEndOfFile())
        errData.append(errHandle.readDataToEndOfFile())
        let o = outData
        let e = errData
        dataLock.unlock()

        var text = String(data: o, encoding: .utf8) ?? ""
        if text.isEmpty {
            text = String(data: e, encoding: .utf8) ?? ""
        }
        if text.isEmpty {
            AppLog.info("arp \(arguments) → empty (status \(process.terminationStatus))")
            return [:]
        }
        return parse(text)
    }

    private static func runARPToTempFile() -> [String: String]? {
        let path = NSTemporaryDirectory() + "qns-arp-\(UUID().uuidString).txt"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/zsh")
        process.arguments = ["-c", "\(AppConstants.arpPath) -a > \(path) 2>&1"]
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return nil
        }
        defer { try? FileManager.default.removeItem(atPath: path) }
        guard let text = try? String(contentsOfFile: path, encoding: .utf8), !text.isEmpty else {
            return [:]
        }
        return parse(text)
    }

    // MARK: - sysctl (Apple arp search() layout)

    private static func loadViaSysctl() -> [String: String] {
        // mib: CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO]
        var needed: Int = 0
        let est = mib.withUnsafeMutableBufferPointer { buf -> Int32 in
            sysctl(buf.baseAddress, u_int(buf.count), nil, &needed, nil, 0)
        }
        if est != 0 || needed == 0 {
            // Some macOS builds return empty for NET_RT_FLAGS; try AF=0
            mib = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_FLAGS, RTF_LLINFO]
            needed = 0
            let est2 = mib.withUnsafeMutableBufferPointer { buf -> Int32 in
                sysctl(buf.baseAddress, u_int(buf.count), nil, &needed, nil, 0)
            }
            if est2 != 0 || needed == 0 {
                return [:]
            }
        }

        let buf = UnsafeMutableRawPointer.allocate(byteCount: needed, alignment: 8)
        defer { buf.deallocate() }
        var size = needed
        let rc = mib.withUnsafeMutableBufferPointer { ptr -> Int32 in
            sysctl(ptr.baseAddress, u_int(ptr.count), buf, &size, nil, 0)
        }
        guard rc == 0, size > 0 else { return [:] }

        var table: [String: String] = [:]
        var offset = 0
        while offset + MemoryLayout<rt_msghdr>.size <= size {
            let rtm = buf.load(fromByteOffset: offset, as: rt_msghdr.self)
            let msgLen = Int(rtm.rtm_msglen)
            guard msgLen > 0 else { break }

            var cp = buf.advanced(by: offset + MemoryLayout<rt_msghdr>.size)
            var dstIP: String?
            var mac: String?

            for i in 0..<Int(RTAX_MAX) {
                guard (Int32(rtm.rtm_addrs) & Int32(1 << i)) != 0 else { continue }
                let sa = cp.assumingMemoryBound(to: sockaddr.self).pointee
                let saLen = Int(sa.sa_len)
                let strideLen = saLen == 0 ? MemoryLayout<UInt32>.size : ((saLen + 3) & ~3)

                if i == Int(RTAX_DST), sa.sa_family == UInt8(AF_INET) {
                    let sin = cp.assumingMemoryBound(to: sockaddr_in.self).pointee
                    var addr = sin.sin_addr
                    if let cstr = inet_ntoa(addr) {
                        dstIP = String(cString: cstr)
                    }
                }
                if i == Int(RTAX_GATEWAY), sa.sa_family == UInt8(AF_LINK) {
                    let sdl = cp.assumingMemoryBound(to: sockaddr_dl.self).pointee
                    if sdl.sdl_alen == 6 {
                        var bytes = [UInt8](repeating: 0, count: 6)
                        withUnsafeBytes(of: sdl) { raw in
                            let dataOff = MemoryLayout.offset(of: \sockaddr_dl.sdl_data)!
                            let nlen = Int(sdl.sdl_nlen)
                            for b in 0..<6 {
                                bytes[b] = raw.load(fromByteOffset: dataOff + nlen + b, as: UInt8.self)
                            }
                        }
                        if bytes.contains(where: { $0 != 0 }) {
                            mac = bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
                        }
                    }
                }
                cp = cp.advanced(by: strideLen)
            }

            // Classic layout fallback: sockaddr_inarp immediately after header, then sdl
            if mac == nil || dstIP == nil {
                let after = buf.advanced(by: offset + MemoryLayout<rt_msghdr>.size)
                let sin = after.assumingMemoryBound(to: sockaddr_in.self).pointee
                if sin.sin_family == UInt8(AF_INET) {
                    var addr = sin.sin_addr
                    if let cstr = inet_ntoa(addr) {
                        let ip = String(cString: cstr)
                        let saLen = max(Int(sin.sin_len), 4)
                        let aligned = (saLen + 3) & ~3
                        let sdlPtr = after.advanced(by: aligned)
                        let sdl = sdlPtr.assumingMemoryBound(to: sockaddr_dl.self).pointee
                        if sdl.sdl_family == UInt8(AF_LINK), sdl.sdl_alen == 6 {
                            var bytes = [UInt8](repeating: 0, count: 6)
                            withUnsafeBytes(of: sdl) { raw in
                                let dataOff = MemoryLayout.offset(of: \sockaddr_dl.sdl_data)!
                                let nlen = Int(sdl.sdl_nlen)
                                for b in 0..<6 {
                                    bytes[b] = raw.load(fromByteOffset: dataOff + nlen + b, as: UInt8.self)
                                }
                            }
                            if bytes.contains(where: { $0 != 0 }) {
                                dstIP = ip
                                mac = bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
                            }
                        }
                    }
                }
            }

            if let dstIP, let mac {
                table[dstIP] = mac
            }
            offset += msgLen
        }
        return table
    }

    // MARK: - Parse

    static func parse(_ output: String) -> [String: String] {
        var table: [String: String] = [:]
        let pattern = #"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]+)"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [:] }

        let ns = output as NSString
        regex.enumerateMatches(in: output, range: NSRange(location: 0, length: ns.length)) { match, _, _ in
            guard let match,
                  match.numberOfRanges >= 3,
                  let ipRange = Range(match.range(at: 1), in: output),
                  let macRange = Range(match.range(at: 2), in: output) else { return }
            let ip = String(output[ipRange])
            let macRaw = String(output[macRange])
            if macRaw.lowercased().hasPrefix("incomplete") { return }
            if let mac = normalizeMAC(macRaw) {
                table[ip] = mac
            }
        }

        if table.isEmpty {
            for line in output.components(separatedBy: .newlines) {
                if line.localizedCaseInsensitiveContains("incomplete") { continue }
                guard line.contains(" at ") else { continue }
                if let open = line.firstIndex(of: "("),
                   let close = line.firstIndex(of: ")"),
                   open < close {
                    let ip = String(line[line.index(after: open)..<close])
                    let afterAt = line.components(separatedBy: " at ").dropFirst().first ?? ""
                    let macToken = afterAt.split(separator: " ").first.map(String.init) ?? ""
                    if let mac = normalizeMAC(macToken) {
                        table[ip] = mac
                    }
                }
            }
        }
        return table
    }

    static func normalizeMAC(_ raw: String) -> String? {
        let parts = raw.split(separator: ":").map(String.init)
        guard parts.count == 6 else { return nil }
        let padded = parts.map { part -> String in
            let hex = part.lowercased()
            guard !hex.isEmpty, hex.count <= 2, hex.allSatisfy(\.isHexDigit) else { return "" }
            return String(repeating: "0", count: max(0, 2 - hex.count)) + hex
        }
        guard padded.allSatisfy({ $0.count == 2 }) else { return nil }
        let mac = padded.joined(separator: ":").uppercased()
        // Drop privacy-placeholder / all-zero (not useful for vendor)
        let compact = mac.replacingOccurrences(of: ":", with: "")
        if compact == "000000000000" || compact == "020000000000" {
            return nil
        }
        return mac
    }
}

private extension Character {
    var isHexDigit: Bool {
        ("0"..."9").contains(self) || ("a"..."f").contains(self) || ("A"..."F").contains(self)
    }
}
