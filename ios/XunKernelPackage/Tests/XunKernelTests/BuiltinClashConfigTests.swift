import Foundation
import Testing
@testable import XunKernel

struct BuiltinClashConfigTests {
    private let sample = """
    mode: rule
    log-level: info
    dns:
        enable: false
        ipv6: true
        enhanced-mode: fake-ip
        default-nameserver: [223.5.5.5, 119.29.29.29]
        nameserver: ['https://doh.pub/dns-query', 'tls://8.8.4.4:853']
        fallback: ['https://dns.cloudflare.com/dns-query']
    proxies:
        - { name: '香港 01', type: trojan, server: hk.example.com, port: 443, password: secret, sni: hk.example.com, skip-cert-verify: true }
        - { name: 'SS-台湾 01', type: ss, server: tw.example.com, port: 8388, cipher: aes-128-gcm, password: secret }
    rules:
        - 'DOMAIN,example.com,DIRECT'
        - 'DOMAIN-SUFFIX,apple.com,DIRECT'
        - 'DOMAIN-KEYWORD,ads,REJECT'
        - 'IP-CIDR,127.0.0.0/8,DIRECT'
        - 'GEOIP,CN,DIRECT'
    """

    @Test
    func parsesTrojanAndShadowsocksNodes() throws {
        let config = try BuiltinClashConfig.parse(yaml: sample)

        #expect(config.proxies.count == 2)
        #expect(config.proxies[0].type == "trojan")
        #expect(config.proxies[0].sni == "hk.example.com")
        #expect(config.proxies[1].type == "ss")
        #expect(config.proxies[1].cipher == "aes-128-gcm")
        #expect(config.connectionMode == .rule)
    }

    @Test
    func resolvesModesAndRoutesIntoKernelConfiguration() throws {
        let builtIn = try BuiltinClashConfig.parse(yaml: sample)

        let direct = TunnelConfiguration.makeDefault(from: builtIn)
            .resolved(using: builtIn)
        #expect(direct.connectionMode == .rule)
        #expect(direct.kernel.upstream.mode == "trojan")
        #expect(direct.kernel.routes.last == .init(action: "proxy", matcher: "match=all"))

        let global = TunnelConfiguration(
            selectedNodeName: "SS-台湾 01",
            connectionMode: .global,
            autoConnect: false,
            ipv6Enabled: true,
            fakeIPEnabled: true,
            localDNSEnabled: false
        ).resolved(using: builtIn)
        #expect(global.kernel.upstream.mode == "ss")
        #expect(global.kernel.upstream.node?.cipher == "aes-128-gcm")
        #expect(global.kernel.routes == [.init(action: "proxy", matcher: "match=all")])
        #expect(global.effectiveLocalDNSEnabled)
        #expect(global.network.dnsServers == ["127.0.0.1"])
        #expect(global.kernel.dns.bootstrap == ["223.5.5.5", "119.29.29.29"])
        #expect(global.kernel.dns.fallbackUpstreams == ["https://dns.cloudflare.com/dns-query"])

        let localDNSOff = TunnelConfiguration(
            selectedNodeName: "香港 01",
            connectionMode: .direct,
            autoConnect: false,
            ipv6Enabled: false,
            fakeIPEnabled: false,
            localDNSEnabled: false
        ).resolved(using: builtIn)
        #expect(localDNSOff.kernel.upstream.mode == "direct")
        #expect(localDNSOff.kernel.routes.isEmpty)
        #expect(localDNSOff.network.dnsServers.isEmpty)
        #expect(localDNSOff.kernel.dns.bootstrap == ["223.5.5.5", "119.29.29.29"])
        #expect(localDNSOff.effectiveLocalDNSEnabled == false)
    }

    @Test
    func ignoresUnsupportedRulesWhileKeepingSupportedSubset() throws {
        let config = try BuiltinClashConfig.parse(yaml: sample)
        let routes = config.makeKernelRoutes()

        #expect(routes.contains(.init(action: "direct", matcher: "domain=example.com")))
        #expect(routes.contains(.init(action: "direct", matcher: "domain_suffix=apple.com")))
        #expect(routes.contains(.init(action: "reject", matcher: "domain_keyword=ads")))
        #expect(routes.contains(.init(action: "direct", matcher: "ip_cidr=127.0.0.0/8")))
        #expect(routes.count == 5)
    }
}
