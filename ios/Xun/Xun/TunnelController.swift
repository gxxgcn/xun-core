import Foundation
import NetworkExtension
import Observation
import UIKit
import XunKernel

@MainActor
@Observable
final class TunnelController {
    var configuration: TunnelConfiguration
    var statusText = "Not Installed"
    var lastError = ""
    var debugLogText = ""
    var isBusy = false

    let availableNodes: [BuiltinProxyNode]

    private let builtInConfig: BuiltinClashConfig
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        builtInConfig = BuiltinClashCatalog.config
        availableNodes = builtInConfig.proxies
        configuration = TunnelConfiguration.makeDefault(from: BuiltinClashCatalog.config)
        installStatusObserver()
    }

    func bootstrap() async {
        do {
            if let stored = try? TunnelConfigurationStore.load() {
                configuration = stored.resolved(using: builtInConfig)
            } else {
                configuration = TunnelConfiguration.makeDefault(from: builtInConfig)
            }
            ensureSelectedNode()
            let manager = try await loadOrCreateManager()
            refreshStatus(manager: manager)
            refreshLastRuntimeStatus()
            await refreshProviderStateIfConnected()
            rebuildDebugLog()
        } catch {
            lastError = error.localizedDescription
            rebuildDebugLog()
        }
    }

    func saveConfiguration() async {
        await perform {
            configuration = configuration.resolved(using: builtInConfig)
            try TunnelConfigurationStore.save(configuration)
            let manager = try await ensureInstalledManager()
            refreshStatus(manager: manager)
            refreshLastRuntimeStatus()
            rebuildDebugLog()
        }
    }

    func connect() async {
        await perform {
            configuration = configuration.resolved(using: builtInConfig)
            try TunnelConfigurationStore.save(configuration)
            let manager = try await ensureInstalledManager()
            if manager.connection.status == .disconnected || manager.connection.status == .invalid {
                try manager.connection.startVPNTunnel(
                    options: ["scenarioID": configuration.kernel.scenarioID as NSString]
                )
            }
            refreshStatus(manager: manager)
            try? await Task.sleep(for: .milliseconds(300))
            refreshStatus(manager: manager)
            refreshLastRuntimeStatus()
            await refreshProviderStateIfConnected()
            rebuildDebugLog()
        }
    }

    func disconnect() async {
        guard let manager else {
            return
        }
        manager.connection.stopVPNTunnel()
        refreshStatus(manager: manager)
        refreshLastRuntimeStatus()
        rebuildDebugLog()
    }

    func selectNode(named name: String) {
        configuration.selectedNodeName = name
    }

    func refreshStatus() {
        refreshStatus(manager: manager)
    }

    func copyDebugLog() {
        UIPasteboard.general.string = debugLogText
    }

    func clearDebugLog() {
        lastError = ""
        debugLogText = ""
        try? TunnelRuntimeStatusStore.clear()
        refreshStatus()
        rebuildDebugLog()
    }

    func refreshDebugPanel() async {
        refreshStatus()
        refreshLastRuntimeStatus()
        await refreshProviderStateIfConnected()
        rebuildDebugLog()
    }

    private func refreshStatus(manager: NETunnelProviderManager?) {
        guard let manager else {
            statusText = "Not Installed"
            return
        }
        statusText = Self.describe(manager.connection.status)
    }

    private func loadOrCreateManager() async throws -> NETunnelProviderManager {
        if let manager {
            return manager
        }

        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = managers.first(where: { manager in
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol else {
                return false
            }
            return proto.providerBundleIdentifier == configuration.providerBundleIdentifier
        }) ?? NETunnelProviderManager()
        self.manager = manager
        return manager
    }

    private func ensureInstalledManager() async throws -> NETunnelProviderManager {
        let manager = try await loadOrCreateManager()
        let protocolConfiguration = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        protocolConfiguration.providerBundleIdentifier = configuration.providerBundleIdentifier
        protocolConfiguration.serverAddress = configuration.network.tunnelRemoteAddress
        protocolConfiguration.providerConfiguration = [
            "schemaVersion": configuration.schemaVersion,
            "configFile": TunnelConfigurationStore.fileName,
        ]

        manager.localizedDescription = "XunTunnel"
        manager.protocolConfiguration = protocolConfiguration
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        return manager
    }

    private func perform(_ operation: () async throws -> Void) async {
        isBusy = true
        defer { isBusy = false }

        do {
            lastError = ""
            ensureSelectedNode()
            try await operation()
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func ensureSelectedNode() {
        if builtInConfig.node(named: configuration.selectedNodeName) == nil {
            configuration.selectedNodeName = builtInConfig.proxies.first?.name ?? ""
        }
    }

    private func installStatusObserver() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self else {
                    return
                }
                self.refreshStatus()
                self.refreshLastRuntimeStatus()
                await self.refreshProviderStateIfConnected()
                self.rebuildDebugLog()
            }
        }
    }

    private func refreshProviderStateIfConnected() async {
        guard
            let manager,
            manager.connection.status == .connected,
            let session = manager.connection as? NETunnelProviderSession
        else {
            return
        }

        do {
            let reply = try await session.sendMessage(["action": "status"])
            guard
                let data = reply,
                let payload = try JSONSerialization.jsonObject(with: data) as? [String: String]
            else {
                return
            }

            let kernelState = payload["state"] ?? "unknown"
            let diagnostic = payload["diagnostic"] ?? ""
            statusText = "\(Self.describe(manager.connection.status)) · kernel \(kernelState)"
            if !diagnostic.isEmpty {
                statusText += " · \(diagnostic)"
            }
            if let providerError = payload["lastError"], !providerError.isEmpty {
                lastError = providerError
            }
            rebuildDebugLog()
        } catch {
            refreshLastRuntimeStatus()
            if lastError.isEmpty {
                lastError = error.localizedDescription
            }
            rebuildDebugLog()
        }
    }

    private func refreshLastRuntimeStatus() {
        guard let runtime = try? TunnelRuntimeStatusStore.load() else {
            return
        }
        if !runtime.lastError.isEmpty {
            lastError = runtime.lastError
        }
        if let manager {
            statusText = "\(Self.describe(manager.connection.status)) · kernel \(runtime.kernelState)"
            if !runtime.diagnostic.isEmpty {
                statusText += " · \(runtime.diagnostic)"
            }
        }
    }

    private func rebuildDebugLog() {
        let runtime = try? TunnelRuntimeStatusStore.load()
        let vpnStatus = manager.map { Self.describe($0.connection.status) } ?? "Not Installed"

        var lines: [String] = []
        lines.append("VPN: \(vpnStatus)")
        lines.append("Status: \(statusText)")
        lines.append("Node: \(configuration.selectedNodeName)")
        lines.append("Mode: \(configuration.connectionMode.rawValue)")
        lines.append("DNS: \(configuration.effectiveLocalDNSEnabled ? "xun" : "system")")
        lines.append("Scenario: \(configuration.kernel.scenarioID)")
        lines.append("Upstream: \(configuration.kernel.upstream.mode)")
        if !lastError.isEmpty {
            lines.append("Error: \(lastError)")
        }
        if let runtime {
            lines.append("VPN State: \(runtime.vpnState)")
            lines.append("Kernel: \(runtime.kernelState)")
            if !runtime.lastError.isEmpty {
                lines.append("Kernel Error: \(runtime.lastError)")
            }
            if !runtime.diagnostic.isEmpty {
                lines.append("Diag: \(runtime.diagnostic)")
            }
            lines.append("Updated: \(ISO8601DateFormatter().string(from: runtime.updatedAt))")
            if !runtime.logLines.isEmpty {
                lines.append("Log:")
                lines.append(contentsOf: runtime.logLines)
            }
        }
        debugLogText = lines.joined(separator: "\n")
    }

    private static func describe(_ status: NEVPNStatus) -> String {
        switch status {
        case .invalid:
            "Invalid"
        case .disconnected:
            "Disconnected"
        case .connecting:
            "Connecting"
        case .connected:
            "Connected"
        case .reasserting:
            "Reasserting"
        case .disconnecting:
            "Disconnecting"
        @unknown default:
            "Unknown"
        }
    }
}

private extension NETunnelProviderManager {
    static func loadAllFromPreferences() async throws -> [NETunnelProviderManager] {
        try await withCheckedThrowingContinuation { continuation in
            loadAllFromPreferences { managers, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                continuation.resume(returning: managers ?? [])
            }
        }
    }
}

private extension NETunnelProviderSession {
    func sendMessage(_ payload: [String: String]) async throws -> Data? {
        let data = try JSONSerialization.data(withJSONObject: payload)
        return try await withCheckedThrowingContinuation { continuation in
            do {
                try sendProviderMessage(data) { reply in
                    continuation.resume(returning: reply)
                }
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}
