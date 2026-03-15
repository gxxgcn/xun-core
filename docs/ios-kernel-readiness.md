# iOS Kernel Readiness

This document tracks the minimum kernel capability needed before wiring `xun-core` into an iOS `Packet Tunnel` extension.

## Current Stage

The current target is an internal-test-grade iOS kernel:

- Swift / Network Extension integration is out of scope
- the kernel must already expose a packet-style ingress that can be driven independently
- `SS` and `Trojan` are the only first-stage protocol gates
- IPv4 TCP is the formal first-stage transport scope

## First-Stage Gates

The following must be true before starting the iOS interface layer:

- real-node web/download baselines are green
- real-node fake-ip web scenarios are green, and fake-ip download is green on the established IPv4 and Trojan AAAA paths; the remaining SS AAAA download case is currently a shared node/path failure with `sing-box`
- real-node TUN web/download scenarios are green for `rust-core`
- route scenarios remain readable and stable in suite report
- at least one SS TLS DNS path and the Trojan DoH/DoT paths are green

## What Is Implemented Now

- `SOCKS` and `DNS` ingress are stable enough for host-mode real-node testing
- a packet-ingress bridge now models Packet Tunnel handoff for `rust-core` TUN scenarios
- fake-ip supports allocation, reverse lookup, expiry, and stable eviction
- fake-ip now has an IPv6 ULA branch for AAAA rewrite and restore, so packet-ingress can validate fake IPv6 allocation before later public IPv6 expansion
- DoH/DoT config can distinguish request URL, transport connect target, and TLS/HTTP naming

## Remaining iOS-Focused Work

- DNS-over-TUN coverage is now in the suite via `realnode_tun_dns_ss_dot`, `realnode_tun_dns_trojan_doh`, and their `AAAA` variants; remaining work is broader path coverage and longer validation
- AAAA-driven local TUN web/download scenarios now validate that packet-ingress DNS and IPv6 literal TCP stay in the same data plane before we move on to broader public IPv6 targets
- fake-ip AAAA local and real-node scenarios now validate that packet-ingress and SOCKS ingress can both restore business hostnames after fake IPv6 allocation
- the current real-node AAAA web scenarios are green; `realnode_fakeip_download_trojan_aaaa` is also green, while `realnode_fakeip_download_ss_aaaa` currently fails for both `xun-core` and `sing-box` during TLS handshake and should be treated as SS node/path verification pending
- longer soak validation for packet-ingress traffic
- second-stage IPv6 / AAAA support
- eventual Swift / NE packet handoff on top of the packet-ingress abstraction

## Second-Stage IPv6 / AAAA Design

The next design stage is intentionally separate from the current IPv4 TCP closure work.

Required design decisions:

- packet ingress now carries and validates an address-family hint; IPv6 literal TCP destinations and AAAA-oriented packet DNS probes can enter the runtime without pretending to be IPv4
- fake-ip for AAAA now uses a fixed IPv6 ULA pool (`fd00:198:18::/48` by default); remaining second-stage work is broader public IPv6 data-plane coverage rather than basic AAAA rewrite support
- DNS rules must distinguish:
  - A / AAAA query handling
  - whether IPv6 answers are allowed
  - whether route policy should prefer IPv4 fallback when IPv6 forwarding is not yet enabled
- real-node IPv6 acceptance should be added only after:
  - direct AAAA resolution is stable
  - packet-ingress TCP can connect to IPv6 destinations
  - route and session attribution remain readable for IPv6 targets
