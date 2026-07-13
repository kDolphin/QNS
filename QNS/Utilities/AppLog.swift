import Foundation
import os

/// Lightweight logging for QNS. Debug messages are compiled out of Release builds.
enum AppLog {
    private static let logger = Logger(subsystem: "com.kdolphin.QNS", category: "scanner")

    static func debug(_ message: String) {
        #if DEBUG
        logger.debug("\(message, privacy: .public)")
        #endif
    }

    static func info(_ message: String) {
        logger.info("\(message, privacy: .public)")
    }

    static func error(_ message: String) {
        logger.error("\(message, privacy: .public)")
    }
}
