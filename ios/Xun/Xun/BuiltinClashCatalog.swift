import XunKernel

enum BuiltinClashCatalog {
    static let rawYAML = #"""
port: 7890
socks-port: 7891
redir-port: 7892
tproxy-port: 7893
allow-lan: true
bind-address: '*'
mode: rule
log-level: info
external-controller: '127.0.0.1:9090'
dns:
    enable: false
    ipv6: true
    default-nameserver: [223.5.5.5, 119.29.29.29, 8.8.8.8]
    enhanced-mode: fake-ip
    use-hosts: true
    nameserver: ['https://doh.pub/dns-query', 'https://dns.alidns.com/dns-query']
    fallback: ['https://doh.dns.sb/dns-query', 'https://dns.cloudflare.com/dns-query', 'tls://8.8.4.4:853']
proxies:
    - { name: '香港 01', type: trojan, server: sss6ec2tqmvjzlm.lmixdqlv3n.com, port: 53401, password: 99882f2f-954e-45f3-b4bc-91accb8a321a, udp: true, sni: lmnode-ixd3fh2v5uqlv3z-lmhk.lma1b2.com, skip-cert-verify: true }
    - { name: 'SS-台湾 01', type: ss, server: sss6ec2tqmvjzlm.lmixdqlv3n.com, port: 50023, cipher: aes-128-gcm, password: 99882f2f-954e-45f3-b4bc-91accb8a321a, udp: true }
rules:
    - 'DOMAIN,lmdyapiv1.lmspeedapp.com,DIRECT'
    - 'DOMAIN-SUFFIX,services.googleapis.cn,龙猫云 - TotoroCloud'
    - 'DOMAIN,safebrowsing.urlsec.qq.com,DIRECT'
    - 'DOMAIN-SUFFIX,apple.com,DIRECT'
    - 'DOMAIN-KEYWORD,google,龙猫云 - TotoroCloud'
    - 'DOMAIN-KEYWORD,admarvel,REJECT'
    - 'DOMAIN-SUFFIX,doubleclick.net,REJECT'
    - 'IP-CIDR,127.0.0.0/8,DIRECT'
    - 'IP-CIDR,172.16.0.0/12,DIRECT'
    - 'IP-CIDR,192.168.0.0/16,DIRECT'
    - 'IP-CIDR,10.0.0.0/8,DIRECT'
    - 'IP-CIDR,17.0.0.0/8,DIRECT'
    - 'IP-CIDR,100.64.0.0/10,DIRECT'
    - 'IP-CIDR,224.0.0.0/4,DIRECT'
    - 'IP-CIDR6,fe80::/10,DIRECT'
    - 'DOMAIN-SUFFIX,cn,DIRECT'
    - 'DOMAIN-KEYWORD,-cn,DIRECT'
    - 'GEOIP,CN,DIRECT'
"""#

    static let config = try! BuiltinClashConfig.parse(yaml: rawYAML)
}
