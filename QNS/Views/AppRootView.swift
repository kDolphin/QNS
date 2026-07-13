import SwiftUI

/// Single-window shell: main UI and in-app modal are siblings — modal is not a child of the scan table.
struct AppRootView: View {
    @StateObject private var sessionManager = SessionManager()
    @StateObject private var scanner = NetworkScanner()
    @StateObject private var modalStore = SessionModalStore()

    var body: some View {
        ZStack {
            ContentView(sessionManager: sessionManager, scanner: scanner)
                .environmentObject(modalStore)
            if modalStore.isPresenting {
                SessionInAppModalLayer(modalStore: modalStore, sessionManager: sessionManager)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(WindowChromeConfigurator())
        .onAppear {
            scanner.sessionManager = sessionManager
            modalStore.bind(scanner: scanner)
        }
    }
}