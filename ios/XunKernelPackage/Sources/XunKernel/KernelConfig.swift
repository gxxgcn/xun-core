import Foundation

public struct KernelConfig: Sendable, Equatable, Codable {
    public struct Listeners: Sendable, Equatable, Codable {
        public var socksAddress: String
        public var metricsAddress: String
        public var dnsAddress: String
        public var packetAddress: String

        public init(
            socksAddress: String = "127.0.0.1:1090",
            metricsAddress: String = "127.0.0.1:9000",
            dnsAddress: String = "127.0.0.1:1053",
            packetAddress: String = "127.0.0.1:1091"
        ) {
            self.socksAddress = socksAddress
            self.metricsAddress = metricsAddress
            self.dnsAddress = dnsAddress
            self.packetAddress = packetAddress
        }
    }

    public struct Tun: Sendable, Equatable, Codable {
        public var enabled: Bool
        public var name: String
        public var hostMode: String?

        public init(
            enabled: Bool = true,
            name: String = "utun233",
            hostMode: String? = "apple_packet_tunnel"
        ) {
            self.enabled = enabled
            self.name = name
            self.hostMode = hostMode
        }
    }

    public struct ProxyNode: Sendable, Equatable, Codable {
        public var protocolName: String
        public var server: String
        public var port: UInt16
        public var password: String
        public var cipher: String?
        public var sni: String?
        public var skipCertVerify: Bool

        public init(
            protocolName: String,
            server: String,
            port: UInt16,
            password: String,
            cipher: String? = nil,
            sni: String? = nil,
            skipCertVerify: Bool = false
        ) {
            self.protocolName = protocolName
            self.server = server
            self.port = port
            self.password = password
            self.cipher = cipher
            self.sni = sni
            self.skipCertVerify = skipCertVerify
        }
    }

    public struct Upstream: Sendable, Equatable, Codable {
        public var mode: String
        public var address: String?
        public var node: ProxyNode?

        public init(mode: String = "direct", address: String? = nil, node: ProxyNode? = nil) {
            self.mode = mode
            self.address = address
            self.node = node
        }
    }

    public struct DNS: Sendable, Equatable, Codable {
        public struct Server: Sendable, Equatable, Codable {
            public var tag: String
            public var kind: String
            public var address: String?
            public var connectAddress: String?
            public var detour: String?
            public var ipv6: Bool?
            public var skipCertVerify: Bool?
            public var sni: String?

            public init(
                tag: String,
                kind: String,
                address: String? = nil,
                connectAddress: String? = nil,
                detour: String? = nil,
                ipv6: Bool? = nil,
                skipCertVerify: Bool? = nil,
                sni: String? = nil
            ) {
                self.tag = tag
                self.kind = kind
                self.address = address
                self.connectAddress = connectAddress
                self.detour = detour
                self.ipv6 = ipv6
                self.skipCertVerify = skipCertVerify
                self.sni = sni
            }
        }

        public struct Policy: Sendable, Equatable, Codable {
            public var cache: Bool
            public var cacheTTLSeconds: UInt64?
            public var preferIPv6: Bool
            public var preferSystemResolvers: Bool
            public var skipPrivateResolversWhenProxying: Bool
            public var fallbackEnabled: Bool
            public var fallbackServers: [String]

            public init(
                cache: Bool = true,
                cacheTTLSeconds: UInt64? = 30,
                preferIPv6: Bool = false,
                preferSystemResolvers: Bool = true,
                skipPrivateResolversWhenProxying: Bool = true,
                fallbackEnabled: Bool = true,
                fallbackServers: [String] = ["8.8.8.8:53"]
            ) {
                self.cache = cache
                self.cacheTTLSeconds = cacheTTLSeconds
                self.preferIPv6 = preferIPv6
                self.preferSystemResolvers = preferSystemResolvers
                self.skipPrivateResolversWhenProxying = skipPrivateResolversWhenProxying
                self.fallbackEnabled = fallbackEnabled
                self.fallbackServers = fallbackServers
            }
        }

        public struct Rule: Sendable, Equatable, Codable {
            public var matcher: String?
            public var queryType: String?
            public var server: String?
            public var detour: String?
            public var disableIPv6: Bool?

            public init(
                matcher: String? = nil,
                queryType: String? = nil,
                server: String? = nil,
                detour: String? = nil,
                disableIPv6: Bool? = nil
            ) {
                self.matcher = matcher
                self.queryType = queryType
                self.server = server
                self.detour = detour
                self.disableIPv6 = disableIPv6
            }
        }

        public struct FakeIP: Sendable, Equatable, Codable {
            public var enabled: Bool
            public var range: String?
            public var rangeV6: String?

            public init(enabled: Bool = false, range: String? = nil, rangeV6: String? = nil) {
                self.enabled = enabled
                self.range = range
                self.rangeV6 = rangeV6
            }
        }

        public var enabled: Bool
        public var strategy: String
        public var bootstrap: [String]
        public var servers: [Server]
        public var policy: Policy
        public var rules: [Rule]
        public var fakeIP: FakeIP
        public var mode: String
        public var upstream: String
        public var cache: Bool
        public var ttlSeconds: UInt64?
        public var fallbackUpstreams: [String]
        public var preferSystemResolvers: Bool
        public var ipv6: Bool

        public init(
            enabled: Bool = true,
            strategy: String = "system_first",
            bootstrap: [String] = [],
            servers: [Server] = [],
            policy: Policy = .init(),
            rules: [Rule] = [],
            fakeIP: FakeIP = .init(),
            mode: String = "direct_udp",
            upstream: String = "1.1.1.1:53",
            cache: Bool = true,
            ttlSeconds: UInt64? = 30,
            fallbackUpstreams: [String] = ["8.8.8.8:53"],
            preferSystemResolvers: Bool = true,
            ipv6: Bool = false
        ) {
            self.enabled = enabled
            self.strategy = strategy
            self.bootstrap = bootstrap
            self.servers = servers
            self.policy = policy
            self.rules = rules
            self.fakeIP = fakeIP
            self.mode = mode
            self.upstream = upstream
            self.cache = cache
            self.ttlSeconds = ttlSeconds
            self.fallbackUpstreams = fallbackUpstreams
            self.preferSystemResolvers = preferSystemResolvers
            self.ipv6 = ipv6
        }
    }

    public struct RouteRule: Sendable, Equatable, Codable {
        public var action: String
        public var matcher: String

        public init(action: String, matcher: String) {
            self.action = action
            self.matcher = matcher
        }
    }

    public struct ExperimentTags: Sendable, Equatable, Codable {
        public var parameterSet: String?
        public var workload: String?
        public var executionMode: String?

        public init(
            parameterSet: String? = nil,
            workload: String? = nil,
            executionMode: String? = nil
        ) {
            self.parameterSet = parameterSet
            self.workload = workload
            self.executionMode = executionMode
        }
    }

    public var serviceName: String
    public var scenarioID: String
    public var targetLabel: String
    public var logLevel: String
    public var listeners: Listeners
    public var tun: Tun
    public var upstream: Upstream
    public var dns: DNS
    public var routes: [RouteRule]
    public var experiment: ExperimentTags

    public init(
        serviceName: String = "xun-core",
        scenarioID: String = "ios-dev",
        targetLabel: String = "ios-xun",
        logLevel: String = "info",
        listeners: Listeners = .init(),
        tun: Tun = .init(),
        upstream: Upstream = .init(),
        dns: DNS = .init(),
        routes: [RouteRule] = [],
        experiment: ExperimentTags = .init()
    ) {
        self.serviceName = serviceName
        self.scenarioID = scenarioID
        self.targetLabel = targetLabel
        self.logLevel = logLevel
        self.listeners = listeners
        self.tun = tun
        self.upstream = upstream
        self.dns = dns
        self.routes = routes
        self.experiment = experiment
    }

    public static func tunnelPrototype() -> Self {
        KernelConfig()
    }
}

#if os(iOS)
import XunKernelFFI

private final class FFIConfigStorage {
    private var cleanup: [() -> Void] = []

    deinit {
        cleanup.reversed().forEach { $0() }
    }

    func cString(_ value: String?) -> UnsafePointer<CChar>? {
        guard let value else {
            return nil
        }

        let duplicated = strdup(value)
        precondition(duplicated != nil, "strdup should allocate")
        cleanup.append {
            free(duplicated)
        }
        return UnsafePointer(duplicated)
    }

    func optionalBool(_ value: Bool?) -> xun_optional_bool_t {
        xun_optional_bool_t(is_some: value != nil, value: value ?? false)
    }

    func optionalU64(_ value: UInt64?) -> xun_optional_u64_t {
        xun_optional_u64_t(is_some: value != nil, value: value ?? 0)
    }

    func cStringArray(_ values: [String]) -> (UnsafePointer<UnsafePointer<CChar>?>?, Int) {
        guard !values.isEmpty else {
            return (nil, 0)
        }

        let pointer = UnsafeMutablePointer<UnsafePointer<CChar>?>.allocate(capacity: values.count)
        for (index, value) in values.enumerated() {
            pointer.advanced(by: index).initialize(to: cString(value))
        }
        cleanup.append {
            pointer.deinitialize(count: values.count)
            pointer.deallocate()
        }
        return (UnsafePointer(pointer), values.count)
    }

    func structPointer<T>(_ value: T) -> UnsafePointer<T> {
        let pointer = UnsafeMutablePointer<T>.allocate(capacity: 1)
        pointer.initialize(to: value)
        cleanup.append {
            pointer.deinitialize(count: 1)
            pointer.deallocate()
        }
        return UnsafePointer(pointer)
    }

    func structArray<T>(_ values: [T]) -> (UnsafePointer<T>?, Int) {
        guard !values.isEmpty else {
            return (nil, 0)
        }

        let pointer = UnsafeMutablePointer<T>.allocate(capacity: values.count)
        pointer.initialize(from: values, count: values.count)
        cleanup.append {
            pointer.deinitialize(count: values.count)
            pointer.deallocate()
        }
        return (UnsafePointer(pointer), values.count)
    }
}

extension KernelConfig {
    func withFFIConfig<R>(
        _ body: (UnsafePointer<xun_core_config_t>) throws -> R
    ) throws -> R {
        let storage = FFIConfigStorage()
        let upstreamNodePointer = upstream.node.map { storage.structPointer($0.ffiConfig(storage: storage)) }

        let dnsServers = dns.servers.map { $0.ffiConfig(storage: storage) }
        let dnsRules = dns.rules.map { $0.ffiConfig(storage: storage) }
        let routeRules = routes.map { $0.ffiConfig(storage: storage) }

        let bootstrap = storage.cStringArray(dns.bootstrap)
        let fallbackUpstreams = storage.cStringArray(dns.fallbackUpstreams)
        let fallbackServers = storage.cStringArray(dns.policy.fallbackServers)
        let dnsServerArray = storage.structArray(dnsServers)
        let dnsRuleArray = storage.structArray(dnsRules)
        let routeArray = storage.structArray(routeRules)

        var ffiConfig = xun_core_config_t(
            service_name: storage.cString(serviceName),
            scenario_id: storage.cString(scenarioID),
            target_label: storage.cString(targetLabel),
            log_level: storage.cString(logLevel),
            listeners: listeners.ffiConfig(storage: storage),
            tun: tun.ffiConfig(storage: storage),
            upstream: upstream.ffiConfig(storage: storage, nodePointer: upstreamNodePointer),
            dns: dns.ffiConfig(
                storage: storage,
                bootstrap: bootstrap,
                servers: dnsServerArray,
                rules: dnsRuleArray,
                fallbackUpstreams: fallbackUpstreams,
                fallbackServers: fallbackServers
            ),
            routes: routeArray.0,
            routes_len: routeArray.1,
            experiment: experiment.ffiConfig(storage: storage)
        )

        return try withUnsafePointer(to: &ffiConfig, body)
    }
}

private extension KernelConfig.Listeners {
    func ffiConfig(storage: FFIConfigStorage) -> xun_listener_config_t {
        xun_listener_config_t(
            socks_addr: storage.cString(socksAddress),
            metrics_addr: storage.cString(metricsAddress),
            dns_addr: storage.cString(dnsAddress),
            packet_addr: storage.cString(packetAddress)
        )
    }
}

private extension KernelConfig.Tun {
    func ffiConfig(storage: FFIConfigStorage) -> xun_tun_config_t {
        xun_tun_config_t(
            enabled: enabled,
            name: storage.cString(name),
            host_mode: storage.cString(hostMode)
        )
    }
}

private extension KernelConfig.ProxyNode {
    func ffiConfig(storage: FFIConfigStorage) -> xun_proxy_node_config_t {
        xun_proxy_node_config_t(
            protocol_name: storage.cString(protocolName),
            server: storage.cString(server),
            port: port,
            password: storage.cString(password),
            cipher: storage.cString(cipher),
            sni: storage.cString(sni),
            skip_cert_verify: skipCertVerify
        )
    }
}

private extension KernelConfig.Upstream {
    func ffiConfig(
        storage: FFIConfigStorage,
        nodePointer: UnsafePointer<xun_proxy_node_config_t>?
    ) -> xun_upstream_config_t {
        xun_upstream_config_t(
            mode: storage.cString(mode),
            address: storage.cString(address),
            node: nodePointer
        )
    }
}

private extension KernelConfig.DNS.Server {
    func ffiConfig(storage: FFIConfigStorage) -> xun_dns_server_config_t {
        xun_dns_server_config_t(
            tag: storage.cString(tag),
            kind: storage.cString(kind),
            address: storage.cString(address),
            connect_address: storage.cString(connectAddress),
            detour: storage.cString(detour),
            ipv6: storage.optionalBool(ipv6),
            skip_cert_verify: storage.optionalBool(skipCertVerify),
            sni: storage.cString(sni)
        )
    }
}

private extension KernelConfig.DNS.Policy {
    func ffiConfig(
        storage: FFIConfigStorage,
        fallbackServers: (UnsafePointer<UnsafePointer<CChar>?>?, Int)
    ) -> xun_dns_policy_config_t {
        xun_dns_policy_config_t(
            cache: cache,
            cache_ttl_seconds: storage.optionalU64(cacheTTLSeconds),
            prefer_ipv6: preferIPv6,
            prefer_system_resolvers: preferSystemResolvers,
            skip_private_resolvers_when_proxying: skipPrivateResolversWhenProxying,
            fallback_enabled: fallbackEnabled,
            fallback_servers: fallbackServers.0,
            fallback_servers_len: fallbackServers.1
        )
    }
}

private extension KernelConfig.DNS.Rule {
    func ffiConfig(storage: FFIConfigStorage) -> xun_dns_rule_config_t {
        xun_dns_rule_config_t(
            matcher: storage.cString(matcher),
            query_type: storage.cString(queryType),
            server: storage.cString(server),
            detour: storage.cString(detour),
            disable_ipv6: storage.optionalBool(disableIPv6)
        )
    }
}

private extension KernelConfig.DNS.FakeIP {
    func ffiConfig(storage: FFIConfigStorage) -> xun_dns_fake_ip_config_t {
        xun_dns_fake_ip_config_t(
            enabled: enabled,
            range: storage.cString(range),
            range_v6: storage.cString(rangeV6)
        )
    }
}

private extension KernelConfig.DNS {
    func ffiConfig(
        storage: FFIConfigStorage,
        bootstrap: (UnsafePointer<UnsafePointer<CChar>?>?, Int),
        servers: (UnsafePointer<xun_dns_server_config_t>?, Int),
        rules: (UnsafePointer<xun_dns_rule_config_t>?, Int),
        fallbackUpstreams: (UnsafePointer<UnsafePointer<CChar>?>?, Int),
        fallbackServers: (UnsafePointer<UnsafePointer<CChar>?>?, Int)
    ) -> xun_dns_config_t {
        xun_dns_config_t(
            enabled: enabled,
            strategy: storage.cString(strategy),
            bootstrap: bootstrap.0,
            bootstrap_len: bootstrap.1,
            servers: servers.0,
            servers_len: servers.1,
            policy: policy.ffiConfig(storage: storage, fallbackServers: fallbackServers),
            rules: rules.0,
            rules_len: rules.1,
            fake_ip: fakeIP.ffiConfig(storage: storage),
            mode: storage.cString(mode),
            upstream: storage.cString(upstream),
            cache: cache,
            ttl_seconds: storage.optionalU64(ttlSeconds),
            fallback_upstreams: fallbackUpstreams.0,
            fallback_upstreams_len: fallbackUpstreams.1,
            prefer_system_resolvers: preferSystemResolvers,
            ipv6: ipv6
        )
    }
}

private extension KernelConfig.RouteRule {
    func ffiConfig(storage: FFIConfigStorage) -> xun_route_rule_t {
        xun_route_rule_t(
            action: storage.cString(action),
            matcher: storage.cString(matcher)
        )
    }
}

private extension KernelConfig.ExperimentTags {
    func ffiConfig(storage: FFIConfigStorage) -> xun_experiment_tags_t {
        xun_experiment_tags_t(
            parameter_set: storage.cString(parameterSet),
            workload: storage.cString(workload),
            execution_mode: storage.cString(executionMode)
        )
    }
}
#endif
