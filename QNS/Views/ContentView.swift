import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct ContentView: View {
    @ObservedObject var sessionManager: SessionManager
    @ObservedObject var scanner: NetworkScanner
    @State private var selectedResults = Set<ScanResult.ID>()
    @State private var filterText = ""
    @State private var showingMACFormatSheet = false
    @State private var showingResetConfirmation = false
    
    private var localIP: String {
        scanner.getLocalIPAddress()
    }
    
    private var filteredResults: [ScanResult] {
        if filterText.isEmpty {
            return scanner.scanResults
        } else {
            return scanner.scanResults.filter { result in
                result.ip.localizedCaseInsensitiveContains(filterText) ||
                (result.macAddress?.localizedCaseInsensitiveContains(filterText) ?? false) ||
                (result.vendor?.localizedCaseInsensitiveContains(filterText) ?? false) ||
                (result.hostname?.localizedCaseInsensitiveContains(filterText) ?? false) ||
                result.method.localizedCaseInsensitiveContains(filterText) ||
                result.openPorts.contains { String($0).contains(filterText) }
            }
        }
    }
    
    private func copyToClipboard(_ text: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
    }

    /// Inset overlay — must not live in the outer VStack or SwiftUI grows the window.
    private var proxyPortScanBanner: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundColor(.orange)
                .font(.system(size: 14))
            Text(String(localized: "proxy_port_scan_warning"))
                .font(.system(size: 12))
                .foregroundColor(.primary)
                .lineLimit(4)
            Spacer(minLength: 8)
            Button(String(localized: "proxy_port_scan_dismiss")) {
                scanner.dismissProxyPortScanWarning()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .background(Color.orange.opacity(0.12))
        .overlay(
            Rectangle()
                .frame(height: 0.5)
                .foregroundColor(Color.orange.opacity(0.35)),
            alignment: .bottom
        )
    }
    
    var body: some View {
        NavigationSplitView {
            SessionSidebar(
                sessionManager: sessionManager,
                showingResetConfirmation: $showingResetConfirmation
            )
        } detail: {
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    TextField(String(localized: "network_range"), text: Binding(
                        get: { sessionManager.currentSession?.networkRange ?? "" },
                        set: { _ in }
                    ))
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 150)
                    .disabled(true)
                    
                    Button(scanner.isScanning ? String(localized: "stop_scan") : String(localized: "start_scan")) {
                        Task {
                            if scanner.isScanning {
                                scanner.stopScan()
                            } else {
                                if let currentSession = sessionManager.currentSession {
                                    await scanner.scanNetwork(currentSession.networkRange)
                                }
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .tint(scanner.isScanning ? .red : .blue)
                    
                    Button(String(localized: "export_csv")) {
                        showingMACFormatSheet = true
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(scanner.scanResults.isEmpty)
                    
                    Spacer()
                    
                    Text(String(format: String(localized: "local_ip"), localIP))
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color(NSColor.controlBackgroundColor).opacity(0.5))

                Group {
                    if scanner.scanResults.isEmpty {
                        VStack(spacing: 16) {
                            Image(systemName: "network")
                                .font(.system(size: 48))
                                .foregroundColor(.secondary)

                            Text(String(localized: "empty_scan_hint"))
                                .font(.headline)
                                .foregroundColor(.secondary)

                            if let currentSession = sessionManager.currentSession {
                                Text(String(format: String(localized: "current_range"), currentSession.networkRange))
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                    VStack(spacing: 0) {
                    if scanner.showProxyPortScanWarning {
                        proxyPortScanBanner
                    }
                    HStack {
                        Text(String(format: String(localized: "devices_found"), scanner.scanResults.count))
                            .font(.headline)
                        
                        if !filterText.isEmpty {
                            Text(String(format: String(localized: "devices_shown"), filteredResults.count))
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        
                        Spacer()
                        
                        if selectedResults.count > 0 {
                            Text(String(format: String(localized: "devices_selected"), selectedResults.count))
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Color(NSColor.controlBackgroundColor).opacity(0.5))
                    
                    HStack {
                        Image(systemName: "magnifyingglass")
                            .foregroundColor(.secondary)
                        
                        TextField(String(localized: "filter_devices_placeholder"), text: $filterText)
                            .textFieldStyle(.plain)
                        
                        if !filterText.isEmpty {
                            Button(action: { filterText = "" }) {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundColor(.secondary)
                            }
                            .toolbarIconButton()
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Color(NSColor.controlBackgroundColor).opacity(0.3))

                    GeometryReader { tableProxy in
                    Table(filteredResults, selection: $selectedResults) {
                        TableColumn(String(localized: "col_ip")) { result in
                            HStack(spacing: 6) {
                                Circle()
                                    .fill(result.isPortScanning ? Color.orange : Color.green)
                                    .frame(width: 6, height: 6)
                                Text(result.ip)
                                    .font(.system(.body, design: .monospaced))
                            }
                        }
                        
                        TableColumn(String(localized: "col_mac")) { result in
                            Text(result.macAddress ?? String(localized: "unknown"))
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundColor(result.macAddress != nil ? .primary : .secondary)
                                .id("\(result.id)-\(result.macAddress ?? "")-\(scanner.resultsRevision)")
                        }
                        
                        TableColumn(String(localized: "col_vendor")) { result in
                            let v = result.vendor ?? String(localized: "unknown")
                            let isKnown = LocalizedLabels.isKnownVendor(result.vendor)
                            Text(v)
                                .font(.system(size: 12))
                                .foregroundColor(isKnown ? .primary : .secondary)
                                .id("\(result.id)-vendor-\(v)-\(scanner.resultsRevision)")
                        }
                        
                        TableColumn(String(localized: "col_hostname")) { result in
                            let hasName = !HostnameHelpers.isMissing(result.hostname)
                            Text(hasName ? (result.hostname ?? "") : String(localized: "unknown"))
                                .font(.system(size: 12))
                                .foregroundColor(hasName ? .primary : .secondary)
                        }
                        
                        TableColumn(String(localized: "col_method")) { result in
                            Text(result.method)
                                .font(.system(size: 11))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(
                                    RoundedRectangle(cornerRadius: 4)
                                        .fill(result.method == "PING" || result.method == "FPING" ? Color.green.opacity(0.2) : Color.blue.opacity(0.2))
                                )
                                .foregroundColor(result.method == "PING" || result.method == "FPING" ? .green : .blue)
                        }
                        .width(min: 60, max: 80)
                        
                        TableColumn(String(localized: "col_ports")) { result in
                            if result.isPortScanning {
                                HStack(spacing: 4) {
                                    ProgressView()
                                        .scaleEffect(0.6)
                                    Text(String(localized: "scanning"))
                                        .font(.system(size: 11))
                                        .foregroundColor(.secondary)
                                }
                            } else if result.openPorts.isEmpty {
                                Text(String(localized: "none"))
                                    .font(.system(size: 12))
                                    .foregroundColor(.secondary)
                            } else {
                                Text(result.openPorts.map(String.init).joined(separator: ", "))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(.primary)
                                    .lineLimit(2)
                            }
                        }
                        .width(min: 120)
                    }
                    .frame(width: tableProxy.size.width, height: tableProxy.size.height)
                    .tableStyle(.inset(alternatesRowBackgrounds: true))
                    .contextMenu(forSelectionType: ScanResult.ID.self) { selection in
                        if let selectedID = selection.first,
                           let selectedResult = filteredResults.first(where: { $0.id == selectedID }),
                           let macAddress = selectedResult.macAddress {
                            
                            Section(String(localized: "context_copy_mac")) {
                                Button("\(String(localized: "cisco_format")) (\(MACAddressUtils.format(macAddress, to: .cisco)))") {
                                    copyToClipboard(MACAddressUtils.format(macAddress, to: .cisco))
                                }
                                
                                Button("\(String(localized: "windows_format")) (\(MACAddressUtils.format(macAddress, to: .windows)))") {
                                    copyToClipboard(MACAddressUtils.format(macAddress, to: .windows))
                                }
                                
                                Button("\(String(localized: "unix_format")) (\(MACAddressUtils.format(macAddress, to: .unix)))") {
                                    copyToClipboard(MACAddressUtils.format(macAddress, to: .unix))
                                }
                                
                                Button("\(String(localized: "huawei_format")) (\(MACAddressUtils.format(macAddress, to: .huawei)))") {
                                    copyToClipboard(MACAddressUtils.format(macAddress, to: .huawei))
                                }
                            }
                            
                            Divider()
                            
                            Section(String(localized: "context_copy_other")) {
                                Button(String(localized: "copy_ip")) {
                                    copyToClipboard(selectedResult.ip)
                                }
                                
                                if let vendor = selectedResult.vendor, LocalizedLabels.isKnownVendor(vendor) {
                                    Button(String(localized: "copy_vendor")) {
                                        copyToClipboard(vendor)
                                    }
                                }
                                
                                if let hostname = selectedResult.hostname, !HostnameHelpers.isMissing(hostname) {
                                    Button(String(localized: "copy_hostname")) {
                                        copyToClipboard(hostname)
                                    }
                                }
                            }
                        } else {
                            Text(String(localized: "no_mac"))
                                .foregroundColor(.secondary)
                        }
                    }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .layoutPriority(-1)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                if scanner.isScanning || !scanner.currentTask.isEmpty {
                    HStack(spacing: 8) {
                        if scanner.isScanning {
                            ProgressView()
                                .scaleEffect(0.7)
                        }

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 4) {
                                Text(scanner.currentTask.isEmpty ? String(localized: "ready") : scanner.currentTask)
                                    .font(.caption)
                                    .foregroundColor(.secondary)

                                if scanner.isScanning {
                                    Text("\(Int(scanner.progress * 100))%")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                }
                            }

                            if scanner.isScanning && scanner.progress > 0 {
                                ProgressView(value: scanner.progress)
                                    .progressViewStyle(LinearProgressViewStyle())
                                    .frame(width: 200)
                            }
                        }

                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color(NSColor.controlBackgroundColor))
                    .overlay(
                        Rectangle()
                            .frame(height: 0.5)
                            .foregroundColor(Color(NSColor.separatorColor)),
                        alignment: .top
                    )
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .sheet(isPresented: $showingMACFormatSheet) {
            MACFormatSelectionView { format in
                exportToCSV(macFormat: format)
            }
        }
        .alert(String(localized: "reset_title"), isPresented: $showingResetConfirmation) {
            Button(String(localized: "cancel"), role: .cancel) { }
            Button(String(localized: "reset"), role: .destructive) {
                sessionManager.clearAllData()
            }
        } message: {
            Text(String(localized: "reset_message"))
        }
    }
    
    private func exportToCSV(macFormat: MACFormat) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd_HH-mm-ss"
        let timestamp = formatter.string(from: Date())
        
        let formatName = MACAddressUtils.formatName(macFormat)
        panel.nameFieldStringValue = "\(sessionManager.currentSession?.displayName ?? String(localized: "scan_results_default"))_\(formatName)_\(timestamp).csv"
        
        panel.begin { response in
            if response == .OK, let url = panel.url {
                Task {
                    let csvContent = await generateCSVContent(macFormat: macFormat)
                    do {
                        try csvContent.write(to: url, atomically: true, encoding: .utf8)
                    } catch {
                        AppLog.error("Export failed: \(error.localizedDescription)")
                    }
                }
            }
        }
    }
    
    private func generateCSVContent(macFormat: MACFormat) async -> String {
        return await MainActor.run {
            var csv = String(localized: "csv_export_header") + "\n"
            
            let csvFormatter = DateFormatter()
            csvFormatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
            
            for result in scanner.scanResults {
                let ip = result.ip
                let mac = result.macAddress != nil ? MACAddressUtils.format(result.macAddress!, to: macFormat) : ""
                let vendor = result.vendor ?? ""
                let method = result.method
                let ports = result.openPorts.map(String.init).joined(separator: ";")
                let time = csvFormatter.string(from: sessionManager.currentSession?.lastScanTime ?? Date())
                
                csv += "\"\(ip)\",\"\(mac)\",\"\(vendor)\",\"\(method)\",\"\(ports)\",\"\(time)\"\n"
            }
            
            return csv
        }
    }
}

struct MACFormatSelectionView: View {
    let onFormatSelected: (MACFormat) -> Void
    @Environment(\.dismiss) private var dismiss
    
    var body: some View {
        VStack(spacing: 20) {
            Text(String(localized: "select_mac_format"))
                .font(.title2)
                .fontWeight(.semibold)
            
            Text(String(localized: "select_mac_format_body"))
                .font(.body)
                .foregroundColor(.secondary)
            
            VStack(spacing: 12) {
                ForEach(MACAddressUtils.allFormats, id: \.self) { format in
                    let info = MACAddressUtils.formatDescription(format)
                    Button(action: {
                        onFormatSelected(format)
                        dismiss()
                    }) {
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(info.name)
                                    .font(.headline)
                                    .foregroundColor(.primary)
                                
                                Text(info.example)
                                    .font(.system(.body, design: .monospaced))
                                    .foregroundColor(.blue)
                                
                                Text(info.description)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            
                            Spacer()
                            
                            Image(systemName: "chevron.right")
                                .foregroundColor(.secondary)
                        }
                        .padding()
                        .background(Color(NSColor.controlBackgroundColor))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                    .focusable(false)
                }
            }
            
            Button(String(localized: "cancel")) {
                dismiss()
            }
            .buttonStyle(.bordered)
        }
        .padding(24)
        .frame(width: 400)
    }
}

#Preview {
    AppRootView()
}
