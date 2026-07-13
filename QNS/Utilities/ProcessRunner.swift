import Foundation

/// Async wrapper around Foundation `Process` so scan work does not block the main actor.
enum ProcessRunner {
    struct Result: Sendable {
        let exitCode: Int32
        let stdout: Data
        let stderr: Data

        var stdoutString: String {
            String(data: stdout, encoding: .utf8) ?? ""
        }

        var stderrString: String {
            String(data: stderr, encoding: .utf8) ?? ""
        }
    }

    /// Run an executable asynchronously off the cooperative thread pool.
    /// Pipes are drained concurrently to avoid deadlock on large stdout (SNMP ARP tables).
    static func run(
        executable: String,
        arguments: [String],
        timeout: TimeInterval? = nil
    ) async -> Result? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: executable)
                process.arguments = arguments
                process.standardInput = FileHandle.nullDevice

                let out = Pipe()
                let err = Pipe()
                process.standardOutput = out
                process.standardError = err

                let lock = NSLock()
                var outData = Data()
                var errData = Data()
                let outHandle = out.fileHandleForReading
                let errHandle = err.fileHandleForReading

                outHandle.readabilityHandler = { h in
                    let chunk = h.availableData
                    if chunk.isEmpty {
                        h.readabilityHandler = nil
                    } else {
                        lock.lock(); outData.append(chunk); lock.unlock()
                    }
                }
                errHandle.readabilityHandler = { h in
                    let chunk = h.availableData
                    if chunk.isEmpty {
                        h.readabilityHandler = nil
                    } else {
                        lock.lock(); errData.append(chunk); lock.unlock()
                    }
                }

                do {
                    try process.run()
                } catch {
                    outHandle.readabilityHandler = nil
                    errHandle.readabilityHandler = nil
                    continuation.resume(returning: nil)
                    return
                }

                if let timeout, timeout > 0 {
                    let deadline = Date().addingTimeInterval(timeout)
                    while process.isRunning, Date() < deadline {
                        Thread.sleep(forTimeInterval: 0.02)
                    }
                    if process.isRunning {
                        process.terminate()
                        process.waitUntilExit()
                    }
                } else {
                    process.waitUntilExit()
                }

                Thread.sleep(forTimeInterval: 0.02)
                outHandle.readabilityHandler = nil
                errHandle.readabilityHandler = nil
                lock.lock()
                outData.append(outHandle.readDataToEndOfFile())
                errData.append(errHandle.readDataToEndOfFile())
                let o = outData
                let e = errData
                lock.unlock()

                continuation.resume(
                    returning: Result(
                        exitCode: process.terminationStatus,
                        stdout: o,
                        stderr: e
                    )
                )
            }
        }
    }

    static func firstExisting(paths: [String]) -> String? {
        paths.first { FileManager.default.fileExists(atPath: $0) }
    }
}
