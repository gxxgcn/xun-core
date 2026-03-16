import Foundation

public struct TunnelRuntimeStatus: Sendable, Equatable, Codable {
    public var vpnState: String
    public var kernelState: String
    public var lastError: String
    public var diagnostic: String
    public var logLines: [String]
    public var updatedAt: Date

    public init(
        vpnState: String = "idle",
        kernelState: String = "idle",
        lastError: String = "",
        diagnostic: String = "",
        logLines: [String] = [],
        updatedAt: Date = .now
    ) {
        self.vpnState = vpnState
        self.kernelState = kernelState
        self.lastError = lastError
        self.diagnostic = diagnostic
        self.logLines = logLines
        self.updatedAt = updatedAt
    }
}

public enum TunnelRuntimeStatusStore {
    public static let fileName = "xun-tunnel-status.json"

    public static func save(_ status: TunnelRuntimeStatus) throws {
        let url = try statusURL()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(status)
        try data.write(to: url, options: .atomic)
    }

    public static func load() throws -> TunnelRuntimeStatus {
        let url = try statusURL()
        let data = try Data(contentsOf: url)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(TunnelRuntimeStatus.self, from: data)
    }

    public static func clear() throws {
        let url = try statusURL()
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    public static func update(
        vpnState: String? = nil,
        kernelState: String? = nil,
        lastError: String? = nil,
        diagnostic: String? = nil,
        appendLog message: String? = nil,
        clearLastError: Bool = false
    ) throws {
        var status = (try? load()) ?? TunnelRuntimeStatus()
        if let vpnState {
            status.vpnState = vpnState
        }
        if let kernelState {
            status.kernelState = kernelState
        }
        if clearLastError {
            status.lastError = ""
        } else if let lastError, !lastError.isEmpty {
            status.lastError = lastError
        }
        if let diagnostic, !diagnostic.isEmpty {
            status.diagnostic = diagnostic
        }
        if let message, !message.isEmpty {
            let formatter = ISO8601DateFormatter()
            let timestamp = formatter.string(from: .now)
            status.logLines.append("[\(timestamp)] \(message)")
            if status.logLines.count > 100 {
                status.logLines.removeFirst(status.logLines.count - 100)
            }
        }
        status.updatedAt = .now
        try save(status)
    }

    public static func statusURL() throws -> URL {
        try TunnelConfigurationStore.configurationURL()
            .deletingLastPathComponent()
            .appendingPathComponent(fileName)
    }
}
