import Foundation
import Combine

struct SNMPConfig: Codable, Equatable {
    let deviceIP: String
    let community: String
    let version: String
    let isManual: Bool

    init(
        deviceIP: String,
        community: String = AppConstants.defaultSNMPCommunity,
        version: String = AppConstants.defaultSNMPVersion,
        isManual: Bool = false
    ) {
        self.deviceIP = deviceIP
        self.community = community
        self.version = version
        self.isManual = isManual
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        deviceIP = try container.decode(String.self, forKey: .deviceIP)
        community = try container.decode(String.self, forKey: .community)
        version = try container.decode(String.self, forKey: .version)
        isManual = try container.decodeIfPresent(Bool.self, forKey: .isManual) ?? false
    }

    enum CodingKeys: String, CodingKey {
        case deviceIP, community, version, isManual
    }
}

final class ScanSession: ObservableObject, Identifiable, Codable {
    let id: UUID
    let networkRange: String
    let createdAt: Date
    @Published var scanResults: [ScanResult] = []
    @Published var lastScanTime: Date?
    @Published var snmpConfig: SNMPConfig?
    @Published var sessionDescription: String = ""

    enum CodingKeys: String, CodingKey {
        case id, networkRange, createdAt, scanResults, lastScanTime, snmpConfig, sessionDescription
    }

    init(id: UUID = UUID(), networkRange: String, description: String = "") {
        self.id = id
        self.networkRange = networkRange
        self.createdAt = Date()
        self.lastScanTime = nil
        self.snmpConfig = nil
        self.sessionDescription = description
    }

    required init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let idString = try container.decodeIfPresent(String.self, forKey: .id),
           let decoded = UUID(uuidString: idString) {
            id = decoded
        } else {
            id = UUID()
        }
        networkRange = try container.decode(String.self, forKey: .networkRange)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        scanResults = try container.decodeIfPresent([ScanResult].self, forKey: .scanResults) ?? []
        lastScanTime = try container.decodeIfPresent(Date.self, forKey: .lastScanTime)
        snmpConfig = try container.decodeIfPresent(SNMPConfig.self, forKey: .snmpConfig)
        sessionDescription = try container.decodeIfPresent(String.self, forKey: .sessionDescription) ?? ""
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id.uuidString, forKey: .id)
        try container.encode(networkRange, forKey: .networkRange)
        try container.encode(createdAt, forKey: .createdAt)
        try container.encode(scanResults, forKey: .scanResults)
        try container.encodeIfPresent(lastScanTime, forKey: .lastScanTime)
        try container.encodeIfPresent(snmpConfig, forKey: .snmpConfig)
        try container.encode(sessionDescription, forKey: .sessionDescription)
    }

    var deviceCount: Int { scanResults.count }

    var displayName: String { networkRange }

    var timeAgo: String {
        guard let lastScan = lastScanTime else {
            return String(localized: "session_never_scanned")
        }
        let interval = Date().timeIntervalSince(lastScan)
        if interval < 60 {
            return String(localized: "session_just_now")
        } else if interval < 3600 {
            return String(format: String(localized: "session_minutes_ago"), Int(interval / 60))
        } else if interval < 86400 {
            return String(format: String(localized: "session_hours_ago"), Int(interval / 3600))
        } else {
            return String(format: String(localized: "session_days_ago"), Int(interval / 86400))
        }
    }
}

final class SessionManager: ObservableObject {
    @Published var sessions: [ScanSession] = []
    @Published var currentSession: ScanSession?

    private let userDefaults = UserDefaults.standard
    private var defaultSessionId: UUID?
    /// Serialize encode + UserDefaults writes off the main thread (large scans freeze the UI otherwise).
    private let persistQueue = DispatchQueue(label: "com.kdolphin.QNS.sessionPersist", qos: .utility)

    init() {
        loadSessions()
        if sessions.isEmpty {
            createDefaultSession()
        } else if let defaultIdString = userDefaults.string(forKey: AppConstants.defaultSessionKey),
                  let uuid = UUID(uuidString: defaultIdString) {
            defaultSessionId = uuid
        }
    }

    func createNewSession(networkRange: String, description: String = "") {
        let newSession = ScanSession(networkRange: networkRange, description: description)
        sessions.append(newSession)
        currentSession = newSession
        saveSessions()
    }

    func selectSession(_ session: ScanSession) {
        currentSession = session
        saveCurrentSessionID()
    }

    func isDefaultSession(_ session: ScanSession) -> Bool {
        session.id == defaultSessionId
    }

    func deleteSession(_ session: ScanSession) {
        guard let index = sessions.firstIndex(where: { $0.id == session.id }) else { return }

        // Drop heavy rows immediately so UI + later encode are cheap
        session.scanResults = []

        sessions.remove(at: index)

        if sessions.isEmpty {
            createDefaultSession()
            return
        }

        if currentSession?.id == session.id {
            currentSession = sessions.first
        }
        if isDefaultSession(session) {
            defaultSessionId = sessions.first?.id
            if let firstSessionId = sessions.first?.id {
                userDefaults.set(firstSessionId.uuidString, forKey: AppConstants.defaultSessionKey)
            }
        }
        saveCurrentSessionID()
        saveSessions()
    }

    private var pendingSaveWork: DispatchWorkItem?

    /// Persist all sessions. Encoding runs off the main actor so delete/reset stay responsive.
    func saveSessions() {
        let snapshot = sessions
        let currentID = currentSession?.id
        persistQueue.async {
            do {
                let data = try JSONEncoder().encode(snapshot)
                UserDefaults.standard.set(data, forKey: AppConstants.sessionsKey)
                if let currentID {
                    UserDefaults.standard.set(currentID.uuidString, forKey: AppConstants.currentSessionKey)
                }
            } catch {
                AppLog.error("Failed to save sessions: \(error.localizedDescription)")
            }
        }
    }

    /// Coalesce rapid UI edits (SNMP form open/save/reopen) so we don't thrash multi‑MB JSON encodes.
    func scheduleSaveSessions(delay: TimeInterval = 1.0) {
        pendingSaveWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.saveSessions()
        }
        pendingSaveWork = work
        persistQueue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    func clearAllData() {
        // UI first — never block main on re-encoding megabytes of old results
        let old = sessions
        sessions = []
        currentSession = nil
        defaultSessionId = nil

        for s in old {
            s.scanResults = []
        }

        persistQueue.async {
            UserDefaults.standard.removeObject(forKey: AppConstants.sessionsKey)
            UserDefaults.standard.removeObject(forKey: AppConstants.currentSessionKey)
            UserDefaults.standard.removeObject(forKey: AppConstants.defaultSessionKey)
        }

        createDefaultSession()
    }

    private func createDefaultSession() {
        let range = LocalNetworkInfo.localNetworkRange()
        let session = ScanSession(networkRange: range)
        sessions = [session]
        currentSession = session
        defaultSessionId = session.id
        userDefaults.set(session.id.uuidString, forKey: AppConstants.defaultSessionKey)
        saveSessions()
    }

    private func saveCurrentSessionID() {
        if let currentSession {
            userDefaults.set(currentSession.id.uuidString, forKey: AppConstants.currentSessionKey)
        }
    }

    private func loadSessions() {
        guard let data = userDefaults.data(forKey: AppConstants.sessionsKey) else { return }
        do {
            sessions = try JSONDecoder().decode([ScanSession].self, from: data)
            if let currentSessionId = userDefaults.string(forKey: AppConstants.currentSessionKey),
               let uuid = UUID(uuidString: currentSessionId) {
                currentSession = sessions.first { $0.id == uuid }
            }
            if currentSession == nil {
                currentSession = sessions.first
            }
        } catch {
            AppLog.error("Failed to load sessions: \(error.localizedDescription)")
            userDefaults.removeObject(forKey: AppConstants.sessionsKey)
            userDefaults.removeObject(forKey: AppConstants.currentSessionKey)
            sessions = []
            currentSession = nil
        }
    }
}
