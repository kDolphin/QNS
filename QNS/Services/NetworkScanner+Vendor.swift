import Foundation

// MARK: - Vendor lookup
extension NetworkScanner {
    func queryVendorInfo() async {
        let targets: [(ScanResult, String)] = await MainActor.run {
            let rows = sessionManager?.currentSession?.scanResults
                ?? scanningSession?.scanResults
                ?? []
            return rows.compactMap { r -> (ScanResult, String)? in
                guard let mac = r.macAddress, !mac.isEmpty else { return nil }
                // Refresh unknown / empty / privacy mislabeled later if needed
                if let v = r.vendor,
                   !v.isEmpty,
                   !LocalizedLabels.isPlaceholderVendor(v) {
                    return nil
                }
                return (r, mac)
            }
        }

        guard !targets.isEmpty else {
            AppLog.info("Vendor lookup: nothing to do")
            return
        }

        AppLog.info("Vendor lookup start for \(targets.count) devices")
        let macs = targets.map(\.1)
        let map = await VendorLookup.lookupMany(macs: macs, concurrency: 8)

        await MainActor.run {
            var updated = 0
            for (result, mac) in targets {
                if let vendor = map[mac] {
                    result.vendor = vendor
                    updated += 1
                }
            }
            self.noteResultsChanged()
            self.sessionManager?.saveSessions()
            AppLog.info("Vendor lookup done updated=\(updated)")
        }
    }

    func getVendor(for macAddress: String) async -> String? {
        let v = await VendorLookup.lookup(mac: macAddress)
        return v
    }

    /// Instant local paint (no network).
    func getLocalVendor(for oui: String) -> String? {
        // oui may be 6 hex chars
        let fake = "\(oui.prefix(2)):\(oui.dropFirst(2).prefix(2)):\(oui.dropFirst(4).prefix(2)):00:00:00"
        return VendorLookup.lookupLocal(mac: fake)
    }
}
