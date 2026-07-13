import Foundation
import SwiftUI

/// Session dialog state + coordination with scan UI refresh (single-window modals).
@MainActor
final class SessionModalStore: ObservableObject {
    enum Active {
        case snmp(SNMPSheetPayload)
        case editDescription(EditDescriptionPayload)
        case newSession(UUID)
    }

    @Published private(set) var active: Active?
    @Published var newNetworkRange: String = ""

    private var pendingMenuWork: DispatchWorkItem?
    private weak var scanner: NetworkScanner?

    var isPresenting: Bool { active != nil }

    func bind(scanner: NetworkScanner) {
        self.scanner = scanner
    }

    func dismiss() {
        pendingMenuWork?.cancel()
        pendingMenuWork = nil
        guard active != nil else { return }
        active = nil
        newNetworkRange = ""
        scanner?.setModalInteractionActive(false)
    }

    /// macOS context menus must fully dismiss before presenting in-window modals.
    func afterContextMenu(_ action: @escaping () -> Void) {
        pendingMenuWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.pendingMenuWork = nil
            action()
        }
        pendingMenuWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35, execute: work)
    }

    func presentNewSession() {
        open(.newSession(UUID())) {
            newNetworkRange = ""
        }
    }

    func presentSNMP(for session: ScanSession) {
        let cfg = session.snmpConfig
        open(.snmp(SNMPSheetPayload(
            id: UUID(),
            sessionID: session.id,
            networkRange: session.networkRange,
            deviceIP: cfg?.deviceIP ?? "",
            community: cfg?.community ?? "public",
            version: cfg?.version ?? "2c"
        )))
    }

    func presentEditDescription(for session: ScanSession) {
        open(.editDescription(EditDescriptionPayload(
            id: UUID(),
            sessionID: session.id,
            networkRange: session.networkRange,
            description: session.sessionDescription
        )))
    }

    private func open(_ modal: Active, prepare: () -> Void = {}) {
        pendingMenuWork?.cancel()
        pendingMenuWork = nil
        active = nil
        prepare()
        active = modal
        scanner?.setModalInteractionActive(true)
    }
}