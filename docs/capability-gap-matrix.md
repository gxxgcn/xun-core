# Capability Gap Matrix

This matrix tracks the current feature gap between `xun-core` and the expected external behavior modeled after `sing-box`.

## Status Legend

- `Scaffolded`: schema or partial implementation exists, but the feature is not production ready
- `Partially wired`: some data-plane behavior exists, but important paths or attribution are missing
- `Behavioral gap`: the feature exists but does not yet match the baseline behavior under real scenarios
- `Closed`: feature behavior and report-chain coverage are in place

| Capability | Current status | Expected behavior vs `sing-box` | Real scenarios | Completion criteria |
| --- | --- | --- | --- | --- |
| `TUN` data plane | Partially wired | A packet-ingress bridge should carry iOS-style Packet Tunnel TCP traffic into the same route/DNS/session model, with real web, download, and DNS behavior comparable to the existing baselines | `realnode_tun_web_page_ss`, `realnode_tun_web_page_trojan`, `realnode_tun_download_ss`, `realnode_tun_download_trojan`, `realnode_tun_dns_ss_dot`, `realnode_tun_dns_trojan_doh`, `realnode_tun_dns_ss_dot_aaaa`, `realnode_tun_dns_trojan_doh_aaaa` | Rust-core TUN scenarios are stably present and green in suite report; remaining work is longer-run validation, broader DNS path coverage, and later Swift/NE packet handoff. |
| `fake-ip` | Partially wired | fake-ip should rewrite A and AAAA answers, restore real domains on outbound, and preserve route correctness under real traffic | `realnode_fakeip_web_page_ss`, `realnode_fakeip_web_page_trojan`, `realnode_fakeip_download_ss`, `realnode_fakeip_download_trojan`, `realnode_fakeip_web_page_ss_aaaa`, `realnode_fakeip_web_page_trojan_aaaa`, `realnode_fakeip_download_ss_aaaa`, `realnode_fakeip_download_trojan_aaaa`, `tun_web_page_fakeip_aaaa_local`, `tun_download_fakeip_aaaa_local` | Fake-ip scenarios behave like equivalent non-fake-ip baselines, with no domain-restore regressions in results. AAAA fake-ip must allocate IPv6 ULA answers and still report the restored business hostname instead of the fake IPv6 target. Current status: local AAAA fake-ip closure is green, real-node AAAA web is green, `realnode_fakeip_download_trojan_aaaa` is green, and `realnode_fakeip_download_ss_aaaa` is a shared TLS-handshake failure with `sing-box`, which should be read as SS node/path verification pending rather than a missing fake-ip AAAA capability. |
| Route policy engine | Behavioral gap | domain, suffix, keyword, IP/CIDR, protocol, and port rules should drive direct/proxy/reject behavior consistently against the baseline | `realnode_route_direct_web_ss`, `realnode_route_direct_web_trojan`, `realnode_route_dns_split_ss`, `realnode_route_dns_split_trojan` | Route scenarios show expected external path decisions and remain readable in bundle summaries and suite report. |
| `DoH over proxy` | Partially wired | proxied DoH should succeed or fail distinctly from generic proxied HTTPS and from plain UDP DNS | `realnode_dns_ss_doh`, `realnode_dns_trojan_doh` | DoH over proxy has dedicated scenario coverage, distinct failure attribution, and stable suite/report visibility. |
| Real-node DNS | Behavioral gap | UDP/TCP/DoH/DoT DNS paths should be comparable to `sing-box`, and shared failures should be marked as node verification issues when appropriate | `realnode_dns_ss`, `realnode_dns_ss_doh`, `realnode_dns_ss_dot`, `realnode_dns_trojan`, `realnode_dns_trojan_doh`, `realnode_dns_trojan_dot` | Shared DNS failures are clearly marked as node-verification-pending style outcomes; kernel-only failures remain distinguishable. |

## Update Rules

- Update this matrix before implementation when adding a new scenario family.
- Update it again after the first red-state run lands in the suite report.
- Mark a capability `Closed` only after real scenarios, suite report inclusion, and viewer readability are all in place.
