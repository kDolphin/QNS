import AppKit
import SwiftUI

/// Lets in-app modal material extend under the titlebar (single-window, not a second NSWindow).
struct WindowChromeConfigurator: NSViewRepresentable {
    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeNSView(context: Context) -> NSView {
        let view = NSView(frame: .zero)
        DispatchQueue.main.async {
            context.coordinator.applyChrome(to: view)
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async {
            context.coordinator.applyChrome(to: nsView)
        }
    }

    final class Coordinator {
        private var clearedInitialFocus = false
        private weak var configuredWindow: NSWindow?

        func applyChrome(to view: NSView) {
            guard let window = view.window else { return }
            if configuredWindow === window { return }
            configuredWindow = window

            window.titlebarAppearsTransparent = true
            window.titleVisibility = .hidden
            window.styleMask.insert([.fullSizeContentView, .resizable, .miniaturizable])
            window.minSize = NSSize(width: 880, height: 480)
            window.maxSize = NSSize(
                width: CGFloat.greatestFiniteMagnitude,
                height: CGFloat.greatestFiniteMagnitude
            )
            window.contentResizeIncrements = NSSize(width: 1, height: 1)
            clearStrayToolbarFocus(in: window)
        }

        func clearStrayToolbarFocus(in window: NSWindow) {
            guard !clearedInitialFocus else { return }
            clearedInitialFocus = true
            DispatchQueue.main.async {
                if let responder = window.firstResponder, responder is NSButton {
                    window.makeFirstResponder(nil)
                }
            }
        }
    }
}

/// In-app modal (single window): light translucent dim — content stays visible underneath.
struct SessionModalBackdrop<Content: View>: View {
    let onDismiss: () -> Void
    @ViewBuilder var content: () -> Content

    var body: some View {
        ZStack(alignment: .center) {
            Color.black.opacity(0.22)
                .ignoresSafeArea(.all)
                .contentShape(Rectangle())
                .onTapGesture(perform: onDismiss)
            content()
                .shadow(color: Color.black.opacity(0.18), radius: 16, y: 6)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .transaction { $0.animation = nil }
    }
}

/// Only depends on `SessionModalStore` — scan progress must not invalidate this layer.
struct SessionInAppModalLayer: View {
    @ObservedObject var modalStore: SessionModalStore
    let sessionManager: SessionManager

    var body: some View {
        switch modalStore.active {
        case .snmp(let payload):
            SessionModalBackdrop { modalStore.dismiss() } content: {
                SNMPConfigSheet(payload: payload, sessionManager: sessionManager) {
                    modalStore.dismiss()
                }
            }
            .id(payload.id)
        case .editDescription(let payload):
            SessionModalBackdrop { modalStore.dismiss() } content: {
                EditDescriptionSheet(payload: payload, sessionManager: sessionManager) {
                    modalStore.dismiss()
                }
            }
            .id(payload.id)
        case .newSession(let panelID):
            SessionModalBackdrop { modalStore.dismiss() } content: {
                NewSessionSheet(
                    networkRange: $modalStore.newNetworkRange,
                    onCreate: { description in
                        let range = modalStore.newNetworkRange
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !range.isEmpty else { return }
                        sessionManager.createNewSession(networkRange: range, description: description)
                        modalStore.dismiss()
                    },
                    onCancel: {
                        modalStore.dismiss()
                    }
                )
            }
            .id(panelID)
        case nil:
            EmptyView()
        }
    }
}