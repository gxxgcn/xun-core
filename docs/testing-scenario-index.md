# Testing Scenario Index

This index maps each scenario family to the capability it is supposed to validate and how its result should be interpreted.

## Reading Rules

- `real-node` scenarios are the primary acceptance signal
- `direct` scenarios are fast sanity checks
- `controlled` scenarios help isolate protocol issues when real-node failures are noisy
- `sing-box` is the behavioral baseline

## Direct Scenarios

| Scenario | Validates | Primary reading rule |
| --- | --- | --- |
| `web_page_basic` | local web open path, TCP connect, local DNS path | If this fails, fix local proxy basics before touching node logic. |
| `file_download_medium` | 10MB daily regression, throughput sanity | Use for fast throughput regressions and timeout regressions. |
| `file_download_large` | sustained transfer and long-lived TCP | Use for long-download stability and timeout tuning. |
| `dns_doh_direct` | direct DoH executor | If both baselines fail, suspect environment/public DoH path. |
| `dns_dot_direct` | direct DoT executor | If both baselines fail, suspect environment/public DoT path. |

## Controlled Scenarios

| Scenario | Validates | Primary reading rule |
| --- | --- | --- |
| `lab_ss_tcp_echo` | SS TCP relay correctness | Kernel/protocol wiring is the primary suspect when this fails. |
| `lab_ss_udp_echo` | SS UDP relay correctness | Use to isolate UDP framing and return-path issues. |
| `lab_ss_udp_echo_streaming` | SS UDP reuse and higher-rate steady throughput | Read `runtime_resource_events_total` for `udp_transport_pool` and direct resolver cache alongside throughput. |
| `lab_trojan_tcp_echo` | Trojan TCP relay correctness | Use to isolate Trojan connect and relay behavior. |
| `lab_trojan_udp_echo` | Trojan UDP framing and return path | Use to isolate Trojan UDP state and timeouts. |
| `lab_trojan_udp_echo_streaming` | Trojan UDP associate reuse and higher-rate steady throughput | Use to judge whether UDP associate reuse lowers churn before moving to real-node workloads. |

## Real-Node Baseline Scenarios

| Scenario | Validates | Primary reading rule |
| --- | --- | --- |
| `realnode_web_page_ss` | real SS node web access | Shared failure is more likely node or public target related. |
| `realnode_web_page_trojan` | real Trojan node web access | Compare directly against `sing-box` before blaming the kernel. |
| `realnode_download_ss` | real SS node sustained download | Use to judge long-lived throughput under a real node. |
| `realnode_download_trojan` | real Trojan node sustained download | Use to judge long-lived throughput under a real node. |
| `realnode_dns_ss` | real SS node UDP DNS | Shared failure should be read as node/DNS-path verification pending. |
| `realnode_dns_ss_doh` | real SS node DoH over proxy | Distinguishes UDP DNS path issues from generic proxied HTTPS; shared TLS-handshake failure should be read as node/path verification pending. |
| `realnode_dns_ss_dot` | real SS node DoT over proxy | Confirms TLS DNS path behavior on SS nodes. |
| `realnode_dns_trojan` | real Trojan node UDP DNS | Shared failure should be read as node/DNS-path verification pending. |
| `realnode_dns_trojan_doh` | real Trojan node DoH over proxy | Confirms HTTPS DNS path behavior on Trojan nodes. |
| `realnode_dns_trojan_dot` | real Trojan node DoT over proxy | Confirms TLS DNS path behavior on Trojan nodes. |

## Fake-IP Scenarios

| Scenario | Validates | Primary reading rule |
| --- | --- | --- |
| `realnode_fakeip_web_page_ss` | fake-ip web path on SS node | Confirms fake-ip rewrite and route restoration for HTTPS page access. |
| `realnode_fakeip_web_page_trojan` | fake-ip web path on Trojan node | Compare to baseline web behavior under the same node. |
| `realnode_fakeip_download_ss` | fake-ip download path on SS node | Confirms long-lived transfer survives fake-ip restore. |
| `realnode_fakeip_download_trojan` | fake-ip download path on Trojan node | Confirms long-lived transfer survives fake-ip restore. |
| `realnode_fakeip_web_page_ss_aaaa` | fake-ip AAAA web path on SS node | Confirms IPv6 ULA fake-ip allocation restores the real domain before HTTPS connect. |
| `realnode_fakeip_web_page_trojan_aaaa` | fake-ip AAAA web path on Trojan node | Compare to the non-fake-ip AAAA or IPv4 baseline under the same node. |
| `realnode_fakeip_download_ss_aaaa` | fake-ip AAAA download path on SS node | Confirms sustained transfer survives fake IPv6 allocation and domain restore; current shared TLS timeout with `sing-box` should be read as SS node/path verification pending. |
| `realnode_fakeip_download_trojan_aaaa` | fake-ip AAAA download path on Trojan node | Confirms sustained transfer survives fake IPv6 allocation and domain restore; this path is currently green. |

## TUN Scenarios

| Scenario | Validates | Primary reading rule |
| --- | --- | --- |
| `realnode_tun_web_page_ss` | TUN ingress web path on SS node | Confirms TUN ingress, route restore, and real HTTPS access work together. |
| `realnode_tun_web_page_trojan` | TUN ingress web path on Trojan node | In the current iOS-first harness, rust-core Packet Tunnel ingress is the primary gate; sing-box remains an external behavior reference elsewhere. |
| `realnode_tun_download_ss` | TUN ingress download path on SS node | Confirms sustained download over the packet-ingress bridge used to model Packet Tunnel handoff. |
| `realnode_tun_download_trojan` | TUN ingress download path on Trojan node | Confirms sustained download over the packet-ingress bridge used to model Packet Tunnel handoff. |
| `realnode_tun_dns_ss_dot` | TUN ingress DNS path on SS node via DoT | Confirms packet-ingress DNS requests enter the kernel DNS chain instead of bypassing it. |
| `realnode_tun_dns_trojan_doh` | TUN ingress DNS path on Trojan node via DoH | Confirms packet-ingress DNS requests can drive the HTTPS-based DNS executor on the iOS-first path. |
| `realnode_tun_dns_ss_dot_aaaa` | TUN ingress AAAA DNS path on SS node via DoT | Confirms packet-ingress DNS can carry IPv6-oriented AAAA queries through the SS DoT path. |
| `realnode_tun_dns_trojan_doh_aaaa` | TUN ingress AAAA DNS path on Trojan node via DoH | Confirms packet-ingress DNS can carry IPv6-oriented AAAA queries through the Trojan DoH path. |
| `tun_web_page_aaaa_local` | TUN ingress AAAA-driven local web path | Confirms packet-ingress DNS AAAA resolution and IPv6 literal TCP web access stay in the same local iOS-first path. |
| `tun_download_aaaa_local` | TUN ingress AAAA-driven local download path | Confirms packet-ingress DNS AAAA resolution and IPv6 literal TCP download stay in the same local iOS-first path. |
| `tun_web_page_fakeip_aaaa_local` | TUN ingress fake-ip AAAA local web path | Confirms packet-ingress DNS can allocate a fake IPv6 and still restore the real host before TCP connect. |
| `tun_download_fakeip_aaaa_local` | TUN ingress fake-ip AAAA local download path | Confirms packet-ingress DNS can allocate a fake IPv6 and preserve long-lived TCP download after restore. |

## Route Policy Scenarios

| Scenario | Validates | Primary reading rule |
| --- | --- | --- |
| `realnode_route_direct_web_ss` | domain-based direct override on SS baseline | Must show that direct rule beats default proxy behavior. |
| `realnode_route_direct_web_trojan` | domain-based direct override on Trojan baseline | Compare final behavior, not internal implementation. |
| `realnode_route_dns_split_ss` | DNS-specific route override on SS baseline | Confirms route and DNS detour interaction. |
| `realnode_route_dns_split_trojan` | DNS-specific route override on Trojan baseline | Confirms route and DNS detour interaction. |

## Operational Notes

- Always regenerate [benchmark-suite-report.json](/Users/aidan/dev/app/next-core/results/benchmark-suite-report.json) after adding or rerunning scenarios.
- The viewer reads the suite report, not raw logs.
- A scenario should never disappear from the suite only because setup failed; if it does, treat that as a report-chain bug.
