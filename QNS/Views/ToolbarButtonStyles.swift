import AppKit
import SwiftUI

/// macOS sidebar/toolbar glyphs — no blue keyboard-focus bezel.
struct PlainToolbarButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.5 : 1)
    }
}

extension View {
    /// Icon-only control in the session sidebar or filter bar.
    func toolbarIconButton() -> some View {
        buttonStyle(PlainToolbarButtonStyle())
            .focusable(false)
    }
}

// MARK: - AppKit toolbar controls (SwiftUI Menu/Button still draw the focus ring)

struct ToolbarMenuItem: Identifiable {
    let id = UUID()
    let title: String
    let action: () -> Void
}

/// Forwards clicks to subviews only — empty container area must not eat hits in SwiftUI.
private final class ToolbarButtonHostView: NSView {
    override func hitTest(_ point: NSPoint) -> NSView? {
        let hit = super.hitTest(point)
        return hit === self ? nil : hit
    }
}

struct ToolbarIconMenuButton: NSViewRepresentable {
    let symbolName: String
    let helpText: String
    let items: [ToolbarMenuItem]

    func makeCoordinator() -> Coordinator {
        Coordinator(items: items)
    }

    func makeNSView(context: Context) -> NSView {
        let container = ToolbarButtonHostView(frame: NSRect(x: 0, y: 0, width: 24, height: 24))
        let button = makeButton(coordinator: context.coordinator)
        container.addSubview(button)
        NSLayoutConstraint.activate([
            button.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            button.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            button.topAnchor.constraint(equalTo: container.topAnchor),
            button.bottomAnchor.constraint(equalTo: container.bottomAnchor),
            container.widthAnchor.constraint(equalToConstant: 24),
            container.heightAnchor.constraint(equalToConstant: 24),
        ])
        context.coordinator.button = button
        return container
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        context.coordinator.items = items
        guard let button = context.coordinator.button else { return }
        button.toolTip = helpText
        rebuildMenu(on: button, coordinator: context.coordinator)
    }

    private func makeButton(coordinator: Coordinator) -> NSButton {
        let button = NSButton(frame: .zero)
        button.translatesAutoresizingMaskIntoConstraints = false
        button.bezelStyle = .inline
        button.isBordered = false
        button.focusRingType = .none
        button.imagePosition = .imageOnly
        button.setButtonType(.momentaryChange)
        button.image = toolbarSymbol(symbolName)
        button.contentTintColor = .secondaryLabelColor
        button.toolTip = helpText
        button.target = coordinator
        button.action = #selector(Coordinator.showMenu(_:))
        rebuildMenu(on: button, coordinator: coordinator)
        return button
    }

    private func rebuildMenu(on button: NSButton, coordinator: Coordinator) {
        let menu = NSMenu()
        for (index, item) in coordinator.items.enumerated() {
            let menuItem = NSMenuItem(
                title: item.title,
                action: #selector(Coordinator.performMenuItem(_:)),
                keyEquivalent: ""
            )
            menuItem.target = coordinator
            menuItem.tag = index
            menu.addItem(menuItem)
        }
        button.menu = menu
    }

    final class Coordinator: NSObject {
        var items: [ToolbarMenuItem]
        weak var button: NSButton?

        init(items: [ToolbarMenuItem]) {
            self.items = items
        }

        @objc func showMenu(_ sender: NSButton) {
            guard let menu = sender.menu else { return }
            let point = NSPoint(x: 0, y: sender.bounds.height)
            menu.popUp(positioning: nil, at: point, in: sender)
        }

        @objc func performMenuItem(_ sender: NSMenuItem) {
            let index = sender.tag
            guard items.indices.contains(index) else { return }
            items[index].action()
        }
    }
}

struct ToolbarIconActionButton: NSViewRepresentable {
    let symbolName: String
    let helpText: String
    var tint: NSColor = .secondaryLabelColor
    var isEnabled: Bool = true
    let action: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(action: action)
    }

    func makeNSView(context: Context) -> NSView {
        let container = ToolbarButtonHostView(frame: NSRect(x: 0, y: 0, width: 24, height: 24))
        let button = makeButton(coordinator: context.coordinator)
        container.addSubview(button)
        NSLayoutConstraint.activate([
            button.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            button.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            button.topAnchor.constraint(equalTo: container.topAnchor),
            button.bottomAnchor.constraint(equalTo: container.bottomAnchor),
            container.widthAnchor.constraint(equalToConstant: 24),
            container.heightAnchor.constraint(equalToConstant: 24),
        ])
        context.coordinator.button = button
        return container
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        context.coordinator.action = action
        guard let button = context.coordinator.button else { return }
        button.toolTip = helpText
        button.isEnabled = isEnabled
        button.contentTintColor = isEnabled ? tint : .tertiaryLabelColor
        button.image = toolbarSymbol(symbolName)
    }

    private func makeButton(coordinator: Coordinator) -> NSButton {
        let button = NSButton(frame: .zero)
        button.translatesAutoresizingMaskIntoConstraints = false
        button.bezelStyle = .inline
        button.isBordered = false
        button.focusRingType = .none
        button.imagePosition = .imageOnly
        button.setButtonType(.momentaryChange)
        button.image = toolbarSymbol(symbolName)
        button.contentTintColor = tint
        button.toolTip = helpText
        button.isEnabled = isEnabled
        button.target = coordinator
        button.action = #selector(Coordinator.click)
        return button
    }

    final class Coordinator: NSObject {
        var action: () -> Void
        weak var button: NSButton?

        init(action: @escaping () -> Void) {
            self.action = action
        }

        @objc func click() {
            action()
        }
    }
}

private func toolbarSymbol(_ name: String) -> NSImage? {
    let config = NSImage.SymbolConfiguration(pointSize: 12, weight: .medium)
    guard let image = NSImage(systemSymbolName: name, accessibilityDescription: nil)?
        .withSymbolConfiguration(config) else { return nil }
    image.isTemplate = true
    return image
}