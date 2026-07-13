import SwiftUI

/// Lightweight sheet payload — never put `ScanSession` (huge scanResults) in sheet state.
struct SNMPSheetPayload: Identifiable {
    /// Fresh UUID every open so SwiftUI always presents a new sheet (same session re-open works).
    let id: UUID
    let sessionID: UUID
    let networkRange: String
    let deviceIP: String
    let community: String
    let version: String
}

struct EditDescriptionPayload: Identifiable {
    let id: UUID
    let sessionID: UUID
    let networkRange: String
    let description: String
}

struct SessionSidebar: View {
    @ObservedObject var sessionManager: SessionManager
    @EnvironmentObject private var modalStore: SessionModalStore
    @Binding var showingResetConfirmation: Bool
    @State private var showingExportPanel = false
    @State private var showingImportPanel = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text(String(localized: "scan_sessions"))
                        .font(.headline)
                        .foregroundColor(.primary)
                    
                    Spacer()
                    
                    ToolbarIconMenuButton(
                        symbolName: "ellipsis.circle",
                        helpText: String(localized: "more_actions"),
                        items: [
                            ToolbarMenuItem(title: String(localized: "export_sessions")) {
                                showingExportPanel = true
                            },
                            ToolbarMenuItem(title: String(localized: "import_sessions")) {
                                showingImportPanel = true
                            },
                        ]
                    )
                    .fixedSize()

                    ToolbarIconActionButton(
                        symbolName: "trash",
                        helpText: String(localized: "reset_data_help"),
                        tint: .systemRed,
                        isEnabled: !sessionManager.sessions.isEmpty
                    ) {
                        showingResetConfirmation = true
                    }

                    ToolbarIconActionButton(
                        symbolName: "plus",
                        helpText: String(localized: "new_session_help")
                    ) {
                        presentNewSessionPanel()
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                
                Divider()
                
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(sessionManager.sessions) { session in
                            let sid = session.id
                            SessionRow(
                                title: session.displayName,
                                subtitle: session.sessionDescription,
                                deviceCount: session.deviceCount,
                                timeAgo: session.timeAgo,
                                isSelected: sessionManager.currentSession?.id == sid,
                                onSelect: {
                                    sessionManager.selectSession(session)
                                },
                                onDelete: {
                                    presentAfterMenuDismiss {
                                        sessionManager.deleteSession(session)
                                    }
                                },
                                onConfigureSNMP: {
                                    modalStore.afterContextMenu {
                                        modalStore.presentSNMP(for: session)
                                    }
                                },
                                onEditDescription: {
                                    modalStore.afterContextMenu {
                                        modalStore.presentEditDescription(for: session)
                                    }
                                }
                            )
                        }
                    }
                    .padding(.horizontal, 4)
                    .padding(.vertical, 4)
                }
                
                Spacer()

                Text(AppInfo.versionLabel)
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity)
                    .padding(.bottom, 8)
        }
        .frame(minWidth: 200, idealWidth: 220)
        .background(Color(NSColor.controlBackgroundColor))
        .fileExporter(
            isPresented: $showingExportPanel,
            document: SessionsCSVDocument(sessions: sessionManager.sessions),
            contentType: .commaSeparatedText,
            defaultFilename: "sessions.csv"
        ) { result in
            switch result {
            case .success(let url):
                AppLog.info(String(format: String(localized: "log_export_success"), url.path))
            case .failure(let error):
                AppLog.error(String(format: String(localized: "log_export_failed"), error.localizedDescription))
            }
        }
        .fileImporter(
            isPresented: $showingImportPanel,
            allowedContentTypes: [.commaSeparatedText],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let url = urls.first {
                    importSessions(from: url)
                }
            case .failure(let error):
                AppLog.error(String(format: String(localized: "log_import_failed"), error.localizedDescription))
            }
        }
    }

    private func presentNewSessionPanel() {
        modalStore.presentNewSession()
    }

    /// Wait for context menu teardown (macOS needs a real beat, not just double-async).
    private func presentAfterMenuDismiss(_ action: @escaping () -> Void) {
        modalStore.afterContextMenu(action)
    }
    private func importSessions(from url: URL) {
        guard url.startAccessingSecurityScopedResource() else {
            AppLog.error(String(localized: "log_file_access_denied"))
            return
        }
        defer { url.stopAccessingSecurityScopedResource() }
        
        do {
            let content = try String(contentsOf: url, encoding: .utf8)
            let lines = content.components(separatedBy: .newlines)
            
            var imported = 0
            for (index, line) in lines.enumerated() {
                if index == 0 { continue }
                
                let trimmedLine = line.trimmingCharacters(in: .whitespaces)
                if trimmedLine.isEmpty { continue }
                
                let fields = trimmedLine.components(separatedBy: ",")
                
                if fields.count >= 1 && !fields[0].isEmpty {
                    let networkRange = fields[0].trimmingCharacters(in: .whitespaces)
                    let description = fields.count >= 2 ? fields[1].trimmingCharacters(in: .whitespaces) : ""
                    
                    sessionManager.createNewSession(networkRange: networkRange, description: description)
                    imported += 1
                }
            }
            
            AppLog.info(String(format: String(localized: "log_import_success"), imported))
        } catch {
            AppLog.error(String(format: String(localized: "log_read_file_failed"), error.localizedDescription))
        }
    }
}

struct SessionRow: View {
    let title: String
    let subtitle: String
    let deviceCount: Int
    let timeAgo: String
    let isSelected: Bool
    let onSelect: () -> Void
    let onDelete: () -> Void
    let onConfigureSNMP: () -> Void
    let onEditDescription: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "folder")
                .font(.system(size: 14))
                .foregroundColor(.secondary)
            
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(.primary)
                    .lineLimit(1)
                
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                }
                
                HStack(spacing: 8) {
                    Text(String(format: String(localized: "session_device_count"), deviceCount))
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                    
                    Text(timeAgo)
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                }
            }
            
            Spacer()
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background(
            RoundedRectangle(cornerRadius: 6)
                .fill(isSelected ? Color.accentColor.opacity(0.2) : Color.clear)
        )
        .contentShape(Rectangle())
        .onTapGesture {
            onSelect()
        }
        .contextMenu {
            Button(String(localized: "ctx_edit_description")) {
                onEditDescription()
            }
            
            Button(String(localized: "ctx_snmp_config")) {
                onConfigureSNMP()
            }
            
            Button(String(localized: "delete"), role: .destructive) {
                onDelete()
            }
        }
    }
}

struct NewSessionSheet: View {
    @Binding var networkRange: String
    @State private var sessionDescription: String = ""
    let onCreate: (String) -> Void
    let onCancel: () -> Void
    
    var body: some View {
        VStack(spacing: 16) {
            Text(String(localized: "new_session_title"))
                .font(.headline)
            
            VStack(alignment: .leading, spacing: 8) {
                Text(String(localized: "label_network_range"))
                    .font(.caption)
                    .foregroundColor(.secondary)
                
                TextField(String(localized: "placeholder_network_range"), text: $networkRange)
                    .textFieldStyle(.roundedBorder)
            }
            
            VStack(alignment: .leading, spacing: 8) {
                Text(String(localized: "label_description_optional"))
                    .font(.caption)
                    .foregroundColor(.secondary)
                
                TextField(String(localized: "placeholder_description"), text: $sessionDescription)
                    .textFieldStyle(.roundedBorder)
            }
            
            HStack(spacing: 12) {
                Button(String(localized: "cancel")) {
                    onCancel()
                }
                .buttonStyle(.bordered)
                
                Button(String(localized: "create")) {
                    onCreate(sessionDescription)
                }
                .buttonStyle(.borderedProminent)
                .disabled(networkRange.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 300)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color(NSColor.windowBackgroundColor))
                .shadow(radius: 12)
        )
    }
}

struct SNMPConfigSheet: View {
    let payload: SNMPSheetPayload
    let sessionManager: SessionManager
    let onDone: () -> Void
    @State private var deviceIP: String
    @State private var community: String
    @State private var version: String

    init(payload: SNMPSheetPayload, sessionManager: SessionManager, onDone: @escaping () -> Void) {
        self.payload = payload
        self.sessionManager = sessionManager
        self.onDone = onDone
        self._deviceIP = State(initialValue: payload.deviceIP)
        self._community = State(initialValue: payload.community)
        self._version = State(initialValue: Self.normalizedVersion(payload.version))
    }

    /// Manual SNMP supports v1 / v2c only (v3 not implemented).
    private static func normalizedVersion(_ version: String) -> String {
        version == "v1" ? "v1" : AppConstants.defaultSNMPVersion
    }

    var body: some View {
        VStack(spacing: 20) {
            Text(String(localized: "snmp_config_title"))
                .font(.headline)

            Text(payload.networkRange)
                .font(.caption)
                .foregroundColor(.secondary)

            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(String(localized: "label_snmp_gateway"))
                        .font(.caption)
                        .foregroundColor(.secondary)

                    TextField(String(localized: "placeholder_snmp_gateway"), text: $deviceIP)
                        .textFieldStyle(.roundedBorder)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(String(localized: "label_snmp_community"))
                        .font(.caption)
                        .foregroundColor(.secondary)

                    TextField(String(localized: "placeholder_snmp_community"), text: $community)
                        .textFieldStyle(.roundedBorder)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(String(localized: "label_snmp_version"))
                        .font(.caption)
                        .foregroundColor(.secondary)

                    Picker(String(localized: "snmp_version_picker"), selection: $version) {
                        Text("v1").tag("v1")
                        Text("2c").tag("2c")
                    }
                    .pickerStyle(.segmented)

                    Text(String(localized: "snmp_version_note"))
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            HStack(spacing: 12) {
                Button(String(localized: "cancel")) {
                    onDone()
                }
                .buttonStyle(.bordered)

                Button(String(localized: "save")) {
                    let ip = deviceIP.trimmingCharacters(in: .whitespacesAndNewlines)
                    let comm = community.trimmingCharacters(in: .whitespacesAndNewlines)
                    if let session = sessionManager.sessions.first(where: { $0.id == payload.sessionID }) {
                        if !ip.isEmpty {
                            session.snmpConfig = SNMPConfig(
                                deviceIP: ip,
                                community: comm.isEmpty ? "public" : comm,
                                version: Self.normalizedVersion(version),
                                isManual: true
                            )
                            UserDefaults.standard.set([
                                "deviceIP": ip,
                                "community": comm.isEmpty ? "public" : comm,
                                "version": version
                            ], forKey: "SNMPCache_\(session.networkRange)")
                        } else {
                            session.snmpConfig = nil
                            UserDefaults.standard.removeObject(forKey: "SNMPCache_\(session.networkRange)")
                            AppLog.info("SNMP manual clear + cache drop for \(session.networkRange)")
                        }
                        // Debounced full encode — repeated open/save must not freeze UI
                        sessionManager.scheduleSaveSessions(delay: 0.8)
                    }
                    onDone()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 350)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color(NSColor.windowBackgroundColor))
                .shadow(radius: 12)
        )
    }
}

struct EditDescriptionSheet: View {
    let payload: EditDescriptionPayload
    let sessionManager: SessionManager
    let onDone: () -> Void
    @State private var description: String

    init(payload: EditDescriptionPayload, sessionManager: SessionManager, onDone: @escaping () -> Void) {
        self.payload = payload
        self.sessionManager = sessionManager
        self.onDone = onDone
        self._description = State(initialValue: payload.description)
    }

    var body: some View {
        VStack(spacing: 16) {
            Text(String(localized: "edit_description_title"))
                .font(.headline)

            VStack(alignment: .leading, spacing: 8) {
                Text(String(format: String(localized: "label_session_network"), payload.networkRange))
                    .font(.caption)
                    .foregroundColor(.secondary)

                Text(String(localized: "label_description"))
                    .font(.caption)
                    .foregroundColor(.secondary)

                TextField(String(localized: "placeholder_description"), text: $description)
                    .textFieldStyle(.roundedBorder)
            }

            HStack(spacing: 12) {
                Button(String(localized: "cancel")) {
                    onDone()
                }
                .buttonStyle(.bordered)

                Button(String(localized: "save")) {
                    if let session = sessionManager.sessions.first(where: { $0.id == payload.sessionID }) {
                        session.sessionDescription = description
                        sessionManager.scheduleSaveSessions(delay: 0.8)
                    }
                    onDone()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 350)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color(NSColor.windowBackgroundColor))
                .shadow(radius: 12)
        )
    }
}

import UniformTypeIdentifiers

struct SessionsCSVDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.commaSeparatedText] }
    
    let sessions: [ScanSession]
    
    init(sessions: [ScanSession]) {
        self.sessions = sessions
    }
    
    init(configuration: ReadConfiguration) throws {
        sessions = []
    }
    
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        let networkCol = String(localized: "csv_sessions_header_network")
        let descriptionCol = String(localized: "csv_sessions_header_description")
        var csvContent = "\(networkCol),\(descriptionCol)\n"
        
        for session in sessions {
            let description = session.sessionDescription.replacingOccurrences(of: ",", with: "，")
            csvContent += "\(session.networkRange),\(description)\n"
        }
        
        guard let data = csvContent.data(using: .utf8) else {
            throw CocoaError(.fileWriteUnknown)
        }
        
        return FileWrapper(regularFileWithContents: data)
    }
}
