import Foundation

public enum ConnectionMode: String, CaseIterable, Sendable, Equatable, Codable {
    case direct
    case rule
    case global

    public var title: String {
        switch self {
        case .direct:
            "Direct"
        case .rule:
            "Rule"
        case .global:
            "Global"
        }
    }
}

public struct TunnelConfiguration: Sendable, Equatable, Codable {
    public struct Network: Sendable, Equatable, Codable {
        public var tunnelRemoteAddress: String
        public var tunnelAddress: String
        public var tunnelSubnetMask: String
        public var mtu: Int?
        public var dnsServers: [String]
        public var matchDomains: [String]
        public var includeDefaultRoute: Bool
        public var socksProxyAddress: String
        public var socksProxyPort: Int

        public init(
            tunnelRemoteAddress: String = "198.18.0.1",
            tunnelAddress: String = "198.18.0.2",
            tunnelSubnetMask: String = "255.255.255.0",
            mtu: Int? = 1500,
            dnsServers: [String] = ["127.0.0.1"],
            matchDomains: [String] = [""],
            includeDefaultRoute: Bool = false,
            socksProxyAddress: String = "127.0.0.1",
            socksProxyPort: Int = 1090
        ) {
            self.tunnelRemoteAddress = tunnelRemoteAddress
            self.tunnelAddress = tunnelAddress
            self.tunnelSubnetMask = tunnelSubnetMask
            self.mtu = mtu
            self.dnsServers = dnsServers
            self.matchDomains = matchDomains
            self.includeDefaultRoute = includeDefaultRoute
            self.socksProxyAddress = socksProxyAddress
            self.socksProxyPort = socksProxyPort
        }
    }

    public static let schemaVersion = 1

    public var schemaVersion: Int
    public var providerBundleIdentifier: String
    public var selectedNodeName: String
    public var connectionMode: ConnectionMode
    public var autoConnect: Bool
    public var ipv6Enabled: Bool
    public var fakeIPEnabled: Bool
    public var localDNSEnabled: Bool
    public var kernel: KernelConfig
    public var network: Network

    public var effectiveLocalDNSEnabled: Bool {
        switch connectionMode {
        case .direct:
            localDNSEnabled
        case .rule, .global:
            true
        }
    }

    public init(
        schemaVersion: Int = TunnelConfiguration.schemaVersion,
        providerBundleIdentifier: String = "com.gongxun.Xun.XunTunnel",
        selectedNodeName: String = "",
        connectionMode: ConnectionMode = .rule,
        autoConnect: Bool = false,
        ipv6Enabled: Bool = false,
        fakeIPEnabled: Bool = false,
        localDNSEnabled: Bool = true,
        kernel: KernelConfig = .tunnelPrototype(),
        network: Network = .init()
    ) {
        self.schemaVersion = schemaVersion
        self.providerBundleIdentifier = providerBundleIdentifier
        self.selectedNodeName = selectedNodeName
        self.connectionMode = connectionMode
        self.autoConnect = autoConnect
        self.ipv6Enabled = ipv6Enabled
        self.fakeIPEnabled = fakeIPEnabled
        self.localDNSEnabled = localDNSEnabled
        self.kernel = kernel
        self.network = network
    }

    public func resolved(using builtInConfig: BuiltinClashConfig) -> TunnelConfiguration {
        var resolved = self
        let useLocalDNS = effectiveLocalDNSEnabled
        let selectedNode = builtInConfig.node(named: selectedNodeName) ?? builtInConfig.proxies.first
        resolved.selectedNodeName = selectedNode?.name ?? ""
        resolved.localDNSEnabled = useLocalDNS
        resolved.kernel.logLevel = builtInConfig.logLevel
        resolved.kernel.dns.enabled = useLocalDNS
        resolved.kernel.dns.ipv6 = ipv6Enabled
        resolved.kernel.dns.policy.preferIPv6 = ipv6Enabled
        resolved.kernel.dns.fakeIP.enabled = fakeIPEnabled
        resolved.kernel.dns.strategy = connectionMode == .direct ? "system_first" : "proxy_first"
        resolved.kernel.dns.mode = useLocalDNS
            ? builtInConfig.recommendedDNSMode(for: connectionMode)
            : "direct_udp"
        resolved.kernel.dns.bootstrap = builtInConfig.bootstrapDNSServers
        resolved.kernel.dns.servers = useLocalDNS
            ? builtInConfig.makeDNSServers(detour: connectionMode == .direct ? "direct" : "proxy")
            : []
        resolved.kernel.dns.upstream = builtInConfig.primaryDNSUpstream ?? resolved.kernel.dns.upstream
        resolved.kernel.dns.fallbackUpstreams = builtInConfig.fallbackDNSUpstreams
        resolved.network.dnsServers = useLocalDNS
            ? ["127.0.0.1"]
            : []
        resolved.network.matchDomains = [""]

        switch connectionMode {
        case .direct:
            resolved.kernel.upstream = .init(mode: "direct", address: nil, node: nil)
            resolved.kernel.routes = []
        case .global:
            if let selectedNode {
                resolved.kernel.upstream = .init(
                    mode: selectedNode.kernelMode,
                    address: nil,
                    node: selectedNode.asKernelNode()
                )
            }
            resolved.kernel.routes = [
                .init(action: "proxy", matcher: "match=all")
            ]
        case .rule:
            if let selectedNode {
                resolved.kernel.upstream = .init(
                    mode: selectedNode.kernelMode,
                    address: nil,
                    node: selectedNode.asKernelNode()
                )
            }
            resolved.kernel.routes = builtInConfig.makeKernelRoutes()
        }

        return resolved
    }
}

public extension TunnelConfiguration {
    static func makeDefault(from builtInConfig: BuiltinClashConfig) -> TunnelConfiguration {
        var configuration = TunnelConfiguration(
            selectedNodeName: builtInConfig.proxies.first?.name ?? "",
            connectionMode: builtInConfig.connectionMode,
            autoConnect: false,
            ipv6Enabled: builtInConfig.dns.ipv6,
            fakeIPEnabled: builtInConfig.dns.enhancedMode == "fake-ip",
            localDNSEnabled: builtInConfig.connectionMode == .direct ? builtInConfig.dns.enable : true
        )
        configuration.kernel.logLevel = builtInConfig.logLevel
        return configuration.resolved(using: builtInConfig)
    }
}

public enum TunnelConfigurationStore {
    public static let fileName = "xun-tunnel-config.json"
    public static let appGroupIdentifier = "group.com.gongxun.Xun"

    public static func save(_ configuration: TunnelConfiguration) throws {
        let url = try configurationURL()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(configuration)
        try data.write(to: url, options: .atomic)
    }

    public static func load() throws -> TunnelConfiguration {
        let url = try configurationURL()
        let data = try Data(contentsOf: url)
        let configuration = try JSONDecoder().decode(TunnelConfiguration.self, from: data)
        guard configuration.schemaVersion == TunnelConfiguration.schemaVersion else {
            throw TunnelConfigurationStoreError.unsupportedSchema(configuration.schemaVersion)
        }
        return configuration
    }

    public static func configurationURL() throws -> URL {
        guard let directory = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupIdentifier
        ) else {
            throw TunnelConfigurationStoreError.unavailableAppGroup(appGroupIdentifier)
        }
        return directory.appendingPathComponent(fileName)
    }
}

public enum TunnelConfigurationStoreError: LocalizedError, Sendable, Equatable {
    case unavailableAppGroup(String)
    case unsupportedSchema(Int)

    public var errorDescription: String? {
        switch self {
        case let .unavailableAppGroup(group):
            return "App Group container is unavailable for \(group)."
        case let .unsupportedSchema(version):
            return "Tunnel configuration schema version \(version) is unsupported."
        }
    }
}
