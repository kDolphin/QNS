import Foundation

enum AppConstants {
    // MARK: - Scan
    static let maxConcurrentTasks = 30
    static let scanTimeout: TimeInterval = 0.2
    static let snmpTimeout: TimeInterval = 10.0
    static let hostnameTimeout: TimeInterval = 3.0
    static let cacheTimeout: TimeInterval = 60.0

    // MARK: - Hostname UDP probes (LAN; keep short so dead hosts don't stall)
    /// Concurrent unicast probes per batch (UDP is cheap).
    static let hostnameProbeConcurrency = 80
    /// mDNS unicast PTR recv timeout (LAN responders answer in <300ms usually).
    static let mdnsUnicastTimeout: TimeInterval = 0.8
    /// LLMNR unicast timeout.
    static let llmnrTimeout: TimeInterval = 0.8
    /// NetBIOS NBSTAT (port 137) timeout — single query only.
    static let netbiosTimeout: TimeInterval = 0.8
    /// DNS reverse PTR timeout.
    static let dnsPtrTimeout: TimeInterval = 1.0
    /// Bonjour NWBrowser listen window per service type.
    static let bonjourBrowseDuration: TimeInterval = 0.9
    /// How many hosts to port-scan at once (each host still probes ports concurrently).
    /// Keep modest while enrichment also runs mDNS/LLMNR sockets in parallel.
    static let portScanHostConcurrency = 3
    /// Concurrent TCP connect probes per host (avoid FD exhaustion / select FD_SETSIZE).
    static let portScanPortConcurrency = 16

    // MARK: - Throttle
    static let networkThrottleDelay: UInt64 = 5_000_000 // 5ms
    static let gentleMode = false

    // MARK: - Ports
    static let commonPorts = [22, 80, 443, 53, 135, 139, 445, 3389]

    // MARK: - TCP discovery anti-proxy (silent; no UI "suspicious" labels)
    /// Random high port used as canary — real hosts almost never answer; TUN often does.
    static let tcpCanaryPortMin = 49152
    static let tcpCanaryPortMax = 63000
    /// How many alive IPs to sample once per scan for global TUN/proxy assessment.
    static let tcpCanarySampleHostCount = 3
    /// Median connect RTT below this (ms) + many opens → treat as local intercept.
    static let tcpProxyRttMs = 3.0
    /// If this many common ports all "open" with tiny RTT, drop (scheme A).
    static let tcpProxyBroadOpenCount = 4
    /// Port-scan: more than this many "open" in the top list → treat as proxy paint, show none.
    static let portScanMaxCredibleOpen = 20
    /// Port-scan: open/probed fraction at low RTT → discard entire result for that host.
    static let portScanProxyOpenFraction = 0.22

    // MARK: - SNMP
    static let defaultSNMPCommunity = "public"
    static let defaultSNMPVersion = "2c"
    /// Batch 1 — this network + common defaults (tried first, communities in parallel per agent).
    /// `public@123` first — common here; bare `public` often blackholes (slow timeout).
    static let snmpCommunitiesPrimary = [
        "public@123",
        "public",
        "public123",
        "private",
        "community"
    ]
    /// Batch 2 — high hit-rate extras from public wordlists (only if batch 1 misses).
    static let snmpCommunitiesSecondary = [
        "manager",
        "admin",
        "monitor",
        "read",
        "write",
        "cisco",
        "switch",
        "secret",
        "password",
        "default",
        "snmp"
    ]
    /// All known communities (primary then secondary, de-duped) for callers that need a flat list.
    static var snmpCommunities: [String] {
        var seen = Set<String>()
        return (snmpCommunitiesPrimary + snmpCommunitiesSecondary).filter { seen.insert($0).inserted }
    }
    /// snmpget probe: 1s is too short for Wehotel_Core etc.; 2s+r1 is reliable.
    static let snmpProbeTimeoutSec = "2"
    static let snmpProbeRetries = "1"
    /// Overall Process kill for one probe (must exceed -t * (1+r) + margin)
    static let snmpProbeProcessTimeout: TimeInterval = 8
    /// snmpwalk ARP table (core switches can return 900+ rows)
    static let snmpWalkTimeoutSec = "10"
    static let snmpWalkRetries = "2"
    static let snmpWalkOverallTimeout: TimeInterval = 90
    /// Prefer bulk walk — plain snmpwalk often times out mid-table on cores (Huawei etc.)
    /// before reaching later subnets (e.g. 10.237.153.x after 10.237.144/159).
    static let snmpBulkWalkPaths = [
        "/usr/bin/snmpbulkwalk",
        "/opt/homebrew/bin/snmpbulkwalk",
        "/usr/local/bin/snmpbulkwalk"
    ]
    static let snmpWalkPaths = [
        "/usr/bin/snmpwalk",
        "/opt/homebrew/bin/snmpwalk",
        "/usr/local/bin/snmpwalk"
    ]
    /// Alias kept for existing call sites (legacy walk)
    static var snmpPaths: [String] { snmpWalkPaths }
    static let snmpGetPaths = [
        "/usr/bin/snmpget",
        "/opt/homebrew/bin/snmpget",
        "/usr/local/bin/snmpget"
    ]
    static let arpTableOID = "1.3.6.1.2.1.4.22.1.2"
    static let sysDescrOID = "1.3.6.1.2.1.1.1.0"
    static let sysNameOID = "1.3.6.1.2.1.1.5.0"
    static let ifPhysAddressOID = "1.3.6.1.2.1.2.2.1.6"

    // MARK: - System tools
    static let pingPath = "/sbin/ping"
    static let arpPath = "/usr/sbin/arp"
    static let fpingPaths = [
        "/opt/homebrew/bin/fping",
        "/usr/local/bin/fping",
        "/usr/bin/fping"
    ]

    // MARK: - Persistence
    static let sessionsKey = "scanSessions"
    static let currentSessionKey = "QNS_CurrentSession"
    static let defaultSessionKey = "QNS_DefaultSession"

    // MARK: - Discovery
    static let gatewayDiscoveryIPs = ["1", "252", "253", "254"]
}
