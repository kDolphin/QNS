import Foundation
import Network
import Combine
import SystemConfiguration

/// Orchestrates LAN discovery. UI state is published; heavy IO runs off-main via `ProcessRunner` / task groups.
final class NetworkScanner: ObservableObject {
    @Published var isScanning = false
    @Published var progress = 0.0
    @Published var currentTask = ""
    /// Bumped whenever scan result rows change in ways SwiftUI might not observe
    /// (nested `ScanSession.scanResults` / non-published fields).
    @Published var resultsRevision: UInt64 = 0
    /// Set when TUN/enhanced-mode proxy makes TCP port results untrustworthy.
    /// UI shows a one-shot tip (not per-row "suspicious" labels).
    @Published var showProxyPortScanWarning = false
    /// Session-level TCP trust after sampling a few IPs (not every host).
    /// `nil` = not assessed yet; `true` = canary closed; `false` = proxy/TUN intercept.
    var tcpProbesTrustworthy: Bool?

    let maxConcurrentTasks = AppConstants.maxConcurrentTasks
    let timeout: TimeInterval = AppConstants.scanTimeout
    var shouldStop = false
    var dynamicTcpTimeout: TimeInterval = 0.05

    weak var sessionManager: SessionManager?
    var scanningSession: ScanSession?

    var snmpCache: [String: String] = [:]
    var snmpCacheTime: Date?
    /// SNMP ARP table cache (remote)
    var cachedARPTable: [String: String]?
    /// Local `arp -a` table cache
    var localARPTableCache: [String: String]?
    var localARPTableCacheTime: Date?
    let cacheTimeout: TimeInterval = AppConstants.cacheTimeout

    var cachedDNSServer: String?

    /// Coalesce table refresh during scans — avoids rebuilding the whole SwiftUI tree every batch.
    private var resultsRevisionCoalesceWork: DispatchWorkItem?
    /// While a session modal is open, defer table refresh so the in-app panel is not torn down.
    private(set) var modalInteractionActive = false
    private var pendingResultsRefresh = false

    var scanResults: [ScanResult] {
        // Touch revision so views that read scanResults also depend on it.
        _ = resultsRevision
        return sessionManager?.currentSession?.scanResults ?? []
    }

    @MainActor
    func setModalInteractionActive(_ active: Bool) {
        modalInteractionActive = active
        if active {
            resultsRevisionCoalesceWork?.cancel()
            resultsRevisionCoalesceWork = nil
        } else if pendingResultsRefresh {
            pendingResultsRefresh = false
            flushResultsRevision()
        }
    }

    @MainActor
    func noteResultsChanged() {
        if modalInteractionActive {
            pendingResultsRefresh = true
            return
        }
        if isScanning {
            resultsRevisionCoalesceWork?.cancel()
            let work = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.resultsRevision &+= 1
                self.resultsRevisionCoalesceWork = nil
            }
            resultsRevisionCoalesceWork = work
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.2, execute: work)
        } else {
            resultsRevisionCoalesceWork?.cancel()
            resultsRevisionCoalesceWork = nil
            resultsRevision &+= 1
        }
    }

    @MainActor
    func flushResultsRevision() {
        resultsRevisionCoalesceWork?.cancel()
        resultsRevisionCoalesceWork = nil
        resultsRevision &+= 1
    }

    enum ScanMethod {
        case ping
        case tcpAll
    }

    func stopScan() {
        shouldStop = true
    }

    @MainActor
    func setCurrentTask(_ task: String) {
        currentTask = task
    }

    /// Call when canary / density checks say local proxy is painting TCP results.
    @MainActor
    func noteTCPProxyInterference() {
        guard !showProxyPortScanWarning else { return }
        showProxyPortScanWarning = true
        AppLog.info("Proxy/TUN interference detected — port scan tip shown")
    }

    @MainActor
    func dismissProxyPortScanWarning() {
        showProxyPortScanWarning = false
    }

    func getLocalIPAddress() -> String {
        LocalNetworkInfo.localIPAddress()
    }

    func getLocalNetworkRange() -> String {
        LocalNetworkInfo.localNetworkRange()
    }

    func isLocalNetworkRange(_ networkRange: String) -> Bool {
        networkRange == LocalNetworkInfo.localNetworkRange()
    }

    func generateIPList(from range: String) -> [String] {
        LocalNetworkInfo.generateIPList(from: range)
    }

    func compareIPAddresses(_ ip1: String, _ ip2: String) -> Bool {
        LocalNetworkInfo.compareIPAddresses(ip1, ip2)
    }

    func isInSameNetwork(_ ip: String, _ networkRange: String) -> Bool {
        LocalNetworkInfo.isInSameNetwork(ip, networkRange)
    }
}
