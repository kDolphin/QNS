import Foundation

/// Thread-safe "run body at most once" — for CheckedContinuation resume-once.
final class OnceGate: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false

    func runOnce(_ body: () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard !done else { return }
        done = true
        body()
    }
}
