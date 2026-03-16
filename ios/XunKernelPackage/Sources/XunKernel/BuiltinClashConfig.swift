import Foundation

public struct BuiltinProxyNode: Sendable, Equatable, Codable, Identifiable {
    public var name: String
    public var type: String
    public var server: String
    public var port: UInt16
    public var password: String
    public var cipher: String?
    public var sni: String?
    public var skipCertVerify: Bool

    public var id: String { name }

    public var kernelMode: String {
        switch type {
        case "ss":
            "ss"
        default:
            "trojan"
        }
    }

    public var subtitle: String {
        "\(type.uppercased()) · \(server):\(port)"
    }

    public func asKernelNode() -> KernelConfig.ProxyNode {
        KernelConfig.ProxyNode(
            protocolName: kernelMode,
            server: server,
            port: port,
            password: password,
            cipher: cipher,
            sni: sni,
            skipCertVerify: skipCertVerify
        )
    }
}

public struct BuiltinClashDNS: Sendable, Equatable, Codable {
    public struct Server: Sendable, Equatable, Codable {
        public var kind: String
        public var address: String
        public var connectAddress: String?
        public var serverName: String?

        public init(kind: String, address: String, connectAddress: String? = nil, serverName: String? = nil) {
            self.kind = kind
            self.address = address
            self.connectAddress = connectAddress
            self.serverName = serverName
        }
    }

    public var enable: Bool
    public var ipv6: Bool
    public var enhancedMode: String?
    public var defaultNameservers: [String]
    public var nameservers: [Server]
    public var fallbackServers: [Server]
}

public struct BuiltinClashConfig: Sendable, Equatable, Codable {
    public var proxies: [BuiltinProxyNode]
    public var connectionMode: ConnectionMode
    public var logLevel: String
    public var dns: BuiltinClashDNS
    public var rules: [String]

    public static func parse(yaml: String) throws -> BuiltinClashConfig {
        var mode = ConnectionMode.rule
        var logLevel = "info"
        var dnsEnable = true
        var dnsIPv6 = false
        var enhancedMode: String?
        var defaultNameservers: [String] = []
        var nameservers: [BuiltinClashDNS.Server] = []
        var fallbackServers: [BuiltinClashDNS.Server] = []
        var proxies: [BuiltinProxyNode] = []
        var rules: [String] = []
        var section: Section?

        for rawLine in yaml.split(whereSeparator: \.isNewline) {
            let line = String(rawLine)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else {
                continue
            }

            if !line.hasPrefix(" ") && trimmed.hasSuffix(":") {
                section = Section(rawValue: String(trimmed.dropLast()))
                continue
            }

            switch section {
            case .dns where line.hasPrefix("    "):
                if let (key, value) = splitKeyValue(trimmed) {
                    switch key {
                    case "enable":
                        dnsEnable = parseBool(value) ?? dnsEnable
                    case "ipv6":
                        dnsIPv6 = parseBool(value) ?? dnsIPv6
                    case "enhanced-mode":
                        enhancedMode = unquote(value)
                    case "default-nameserver":
                        defaultNameservers = parseArray(value)
                    case "nameserver":
                        nameservers = parseArray(value).compactMap(parseDNSServer)
                    case "fallback":
                        fallbackServers = parseArray(value).compactMap(parseDNSServer)
                    default:
                        break
                    }
                }
            case .proxies where trimmed.hasPrefix("- {"):
                if let proxy = parseProxy(trimmed) {
                    proxies.append(proxy)
                }
            case .rules where trimmed.hasPrefix("- "):
                rules.append(unquote(String(trimmed.dropFirst(2))))
            default:
                if let (key, value) = splitKeyValue(trimmed) {
                    switch key {
                    case "mode":
                        mode = ConnectionMode(rawValue: unquote(value)) ?? .rule
                    case "log-level":
                        logLevel = unquote(value)
                    default:
                        break
                    }
                }
            }
        }

        guard !proxies.isEmpty else {
            throw BuiltinClashConfigError.noProxies
        }

        return BuiltinClashConfig(
            proxies: proxies,
            connectionMode: mode,
            logLevel: logLevel,
            dns: BuiltinClashDNS(
                enable: dnsEnable,
                ipv6: dnsIPv6,
                enhancedMode: enhancedMode,
                defaultNameservers: defaultNameservers,
                nameservers: nameservers,
                fallbackServers: fallbackServers
            ),
            rules: rules
        )
    }

    public func node(named name: String) -> BuiltinProxyNode? {
        proxies.first(where: { $0.name == name })
    }

    public func makeDNSServers(detour: String) -> [KernelConfig.DNS.Server] {
        dns.nameservers.enumerated().map { index, address in
            KernelConfig.DNS.Server(
                tag: "builtin-\(index)",
                kind: address.kind,
                address: address.address,
                connectAddress: address.connectAddress,
                detour: detour,
                ipv6: dns.ipv6,
                skipCertVerify: nil,
                sni: address.serverName
            )
        }
    }

    public var primaryDNSUpstream: String? {
        dns.nameservers.first?.address
    }

    public var fallbackDNSUpstreams: [String] {
        let explicitFallbacks = dns.fallbackServers.map(\.address)
        if !explicitFallbacks.isEmpty {
            return explicitFallbacks
        }
        return dns.nameservers.dropFirst().map(\.address)
    }

    public var bootstrapDNSServers: [String] {
        let primary = dns.defaultNameservers.filter(Self.isIPAddress)
        if !primary.isEmpty {
            return primary
        }

        let derived = dns.nameservers
            .compactMap(\.connectAddress)
            .filter(Self.isIPAddress)
        return derived.isEmpty ? ["1.1.1.1"] : derived
    }

    public func recommendedDNSMode(for connectionMode: ConnectionMode) -> String {
        guard connectionMode != .direct else {
            return "forward"
        }
        let kind = dns.nameservers.first?.kind ?? "udp"
        switch kind {
        case "doh", "dot", "tcp":
            return "proxy_tcp"
        default:
            return "proxy_udp"
        }
    }

    public func makeKernelRoutes() -> [KernelConfig.RouteRule] {
        var routes = rules.compactMap(Self.makeKernelRouteRule(from:))
        routes.append(.init(action: "proxy", matcher: "match=all"))
        return routes
    }
}

public enum BuiltinClashConfigError: Error, Equatable {
    case noProxies
}

private enum Section: String {
    case dns
    case proxies
    case rules
}

private extension BuiltinClashConfig {
    static func splitKeyValue(_ line: String) -> (String, String)? {
        guard let separator = line.firstIndex(of: ":") else {
            return nil
        }
        let key = String(line[..<separator]).trimmingCharacters(in: .whitespaces)
        let value = String(line[line.index(after: separator)...]).trimmingCharacters(in: .whitespaces)
        return (key, value)
    }

    static func parseBool(_ value: String) -> Bool? {
        switch unquote(value).lowercased() {
        case "true":
            true
        case "false":
            false
        default:
            nil
        }
    }

    static func parseArray(_ value: String) -> [String] {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("["), trimmed.hasSuffix("]") else {
            return []
        }
        let inner = String(trimmed.dropFirst().dropLast())
        return splitTopLevel(inner, separator: ",").map(unquote)
    }

    static func parseProxy(_ line: String) -> BuiltinProxyNode? {
        guard
            let open = line.firstIndex(of: "{"),
            let close = line.lastIndex(of: "}")
        else {
            return nil
        }
        let body = String(line[line.index(after: open)..<close])
        let pairs = splitTopLevel(body, separator: ",")
        var values: [String: String] = [:]
        for pair in pairs {
            guard let (key, value) = splitKeyValue(pair) else {
                continue
            }
            values[key] = unquote(value)
        }

        guard
            let name = values["name"],
            let type = values["type"],
            let server = values["server"],
            let portString = values["port"],
            let port = UInt16(portString),
            let password = values["password"],
            type == "ss" || type == "trojan"
        else {
            return nil
        }

        return BuiltinProxyNode(
            name: name,
            type: type,
            server: server,
            port: port,
            password: password,
            cipher: values["cipher"],
            sni: values["sni"],
            skipCertVerify: parseBool(values["skip-cert-verify"] ?? "") ?? false
        )
    }

    static func splitTopLevel(_ input: String, separator: Character) -> [String] {
        var result: [String] = []
        var current = ""
        var quote: Character?
        var bracketDepth = 0
        var braceDepth = 0

        for character in input {
            if let activeQuote = quote {
                current.append(character)
                if character == activeQuote {
                    quote = nil
                }
                continue
            }

            switch character {
            case "'", "\"":
                quote = character
                current.append(character)
            case "[":
                bracketDepth += 1
                current.append(character)
            case "]":
                bracketDepth = max(0, bracketDepth - 1)
                current.append(character)
            case "{":
                braceDepth += 1
                current.append(character)
            case "}":
                braceDepth = max(0, braceDepth - 1)
                current.append(character)
            default:
                if character == separator && bracketDepth == 0 && braceDepth == 0 {
                    let piece = current.trimmingCharacters(in: .whitespaces)
                    if !piece.isEmpty {
                        result.append(piece)
                    }
                    current.removeAll(keepingCapacity: true)
                } else {
                    current.append(character)
                }
            }
        }

        let tail = current.trimmingCharacters(in: .whitespaces)
        if !tail.isEmpty {
            result.append(tail)
        }
        return result
    }

    static func unquote(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        guard trimmed.count >= 2 else {
            return trimmed
        }
        if (trimmed.hasPrefix("'") && trimmed.hasSuffix("'"))
            || (trimmed.hasPrefix("\"") && trimmed.hasSuffix("\"")) {
            return String(trimmed.dropFirst().dropLast())
        }
        return trimmed
    }

    static func dnsKind(for value: String) -> String {
        let lower = value.lowercased()
        if lower.hasPrefix("https://") {
            return "doh"
        }
        if lower.hasPrefix("tls://") {
            return "dot"
        }
        if lower.hasPrefix("tcp://") {
            return "tcp"
        }
        return "udp"
    }

    static func parseDNSServer(_ value: String) -> BuiltinClashDNS.Server? {
        let cleaned = unquote(value)
        let kind = dnsKind(for: cleaned)
        switch kind {
        case "doh":
            guard let url = URL(string: cleaned), let host = url.host else {
                return nil
            }
            return .init(kind: kind, address: cleaned, connectAddress: host, serverName: host)
        case "dot", "tcp":
            let trimmed = cleaned.replacingOccurrences(of: "tls://", with: "")
                .replacingOccurrences(of: "tcp://", with: "")
            let host = trimmed.split(separator: ":").first.map(String.init)
            return .init(kind: kind, address: cleaned, connectAddress: host, serverName: host)
        default:
            return .init(kind: kind, address: cleaned, connectAddress: hostForAddress(cleaned))
        }
    }

    static func hostForAddress(_ value: String) -> String? {
        value.split(separator: ":").first.map(String.init)
    }

    static func isIPAddress(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return false
        }

        let ipv4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
        if trimmed.wholeMatch(of: ipv4) != nil {
            return true
        }

        // NE accepts raw IPv6 literals; zone identifiers are excluded here.
        let ipv6 = /^[0-9A-Fa-f:]+$/
        return trimmed.contains(":") && trimmed.wholeMatch(of: ipv6) != nil
    }

    static func makeKernelRouteRule(from rule: String) -> KernelConfig.RouteRule? {
        let parts = splitTopLevel(rule, separator: ",")
        guard parts.count >= 3 else {
            return nil
        }

        let ruleType = unquote(parts[0]).uppercased()
        let value = unquote(parts[1])
        let action = unquote(parts[2]).uppercased()

        let mappedAction: String
        switch action {
        case "DIRECT":
            mappedAction = "direct"
        case "REJECT":
            mappedAction = "reject"
        default:
            return nil
        }

        let matcher: String
        switch ruleType {
        case "DOMAIN":
            matcher = "domain=\(value)"
        case "DOMAIN-SUFFIX":
            matcher = "domain_suffix=\(value)"
        case "DOMAIN-KEYWORD":
            matcher = "domain_keyword=\(value)"
        case "IP-CIDR":
            matcher = "ip_cidr=\(value)"
        default:
            return nil
        }

        return .init(action: mappedAction, matcher: matcher)
    }
}
