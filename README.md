# xun-core

`xun-core` is a host-first engineering testbed for a next-generation Rust proxy kernel. The repository is optimized for protocol validation, observability, controlled regression testing, and baseline comparison against `sing-box` before product-layer integration.

The current default workflow is `macOS host-first`:
- `xun-core` runs directly on the host
- `sing-box` runs directly on the host as the reference baseline
- `harness` orchestrates local target services, scenario execution, result bundles, and suite aggregation
- `viewer` renders a single suite JSON into a human-readable report

## What It Already Covers

- Real-node `SS / Trojan` web, download, and DNS scenarios
- Lab-grade `TCP echo / UDP echo / DNS` correctness scenarios
- `10MB / 100MB` download baselines for fast regression and sustained-throughput checks
- Real-node scenarios aggregated over `3` samples by default
- Advanced DNS foundations:
  - system resolver first
  - fixed upstream UDP / TCP / DoH / DoT
  - fallback chains
  - IPv4 / IPv6 strategy
  - direct vs proxy DNS detour
- Route decision, DNS strategy, and fallback usage in structured results and viewer output

## Repository Layout

- `core/`
  Rust kernel crates, transport logic, routing, metrics, and runtime glue.
- `harness/`
  Scenario validation, execution orchestration, aggregation, and result packaging.
- `scenarios/v1/`
  Versioned YAML scenarios.
- `deploy/compose/traffic-gen/traffic.py`
  Traffic driver for web, download, DNS, TCP echo, and UDP echo flows.
- `scripts/host_services.py`
  Local HTTP / TCP / UDP / DNS target services for host mode.
- `viewer/report-viewer.html`
  Browser-based suite viewer.
- `results/`
  Generated run bundles and suite reports.
- `docs/`
  Configuration references and supporting examples.
  Recommended target architecture:
  [final-kernel-architecture.md](/Users/aidan/dev/app/next-core/docs/final-kernel-architecture.md)

## Runtime Requirements

- Rust toolchain
- macOS
- `sing-box` available on the shell path
- Python 3

## Primary Commands

Validate a scenario:

```bash
cargo run -p harness -- validate --scenario-id web_page_basic
```

Run a scenario:

```bash
cargo run -p harness -- run --scenario-id web_page_basic --target all
```

Run a real-node download scenario:

```bash
cargo run -p harness -- run --scenario-id realnode_download_trojan --target all
```

Regenerate the suite report:

```bash
cargo run -p harness -- suite-report
```

The suite report is written to:

- [benchmark-suite-report.json](/Users/aidan/dev/app/next-core/results/benchmark-suite-report.json)

## Scenario Tiers

Fast regression:
- `web_page_basic`
- `file_download_medium`
- `lab_ss_tcp_echo`
- `lab_ss_udp_echo`
- `lab_trojan_tcp_echo`
- `lab_trojan_udp_echo`
- `realnode_dns_trojan`

Optimization verification:
- `file_download_large`
- `realnode_web_page_ss`
- `realnode_web_page_trojan`
- `realnode_download_ss`
- `realnode_download_trojan`
- `realnode_dns_ss`
- `dns_doh_direct`
- `dns_dot_direct`
- `realnode_dns_ss_doh`
- `realnode_dns_trojan_dot`

Execution defaults:
- `realnode_*` scenarios run `3` samples by default
- `lab_*` and direct scenarios run `1` sample by default
- If `rust-core` and `sing-box` fail the same real DNS scenario, the result is interpreted as `node verification pending`, not as a kernel-only failure

## DNS Model

The current DNS layer supports:
- system resolver first
- public resolver fallback
- `direct / proxy` DNS detour
- `UDP / TCP / DoH / DoT`
- IPv6 control

Recommended interpretation:
- Real web and download scenarios prefer system DNS first, then fall back to public resolvers
- Dedicated DNS probe scenarios intentionally keep explicit public targets so the node DNS path can be tested directly

## Results and Viewer

Primary outputs:

- Suite report:
  [benchmark-suite-report.json](/Users/aidan/dev/app/next-core/results/benchmark-suite-report.json)
- Viewer:
  [report-viewer.html](/Users/aidan/dev/app/next-core/viewer/report-viewer.html)
- Test methodology:
  [testing-methodology.md](/Users/aidan/dev/app/next-core/docs/testing-methodology.md)

The viewer currently surfaces:
- baseline origin
- protocol completion status
- scenario parameters
- compact result tables
- DNS conclusion cards
- expandable error details

## Cleanup

Remove lightweight local junk:

```bash
make clean
```

Remove Rust build artifacts:

```bash
make clean-build
```

Remove generated result bundles:

```bash
make clean-results
```

Remove all local artifacts:

```bash
make clean-all
```

Underlying script:
- [cleanup.sh](/Users/aidan/dev/app/next-core/scripts/cleanup.sh)

## TODO

- [ ] Implement a real `TUN` data plane. The current `TUN` path remains scaffolded and is not yet a production-grade system proxy path.
- [ ] Bring `fake-ip` from schema reservation to a formal data-plane capability.
- [ ] Deepen `DoH over proxy` validation with more dedicated scenarios and network profiles.
- [ ] Expand route execution beyond fixed scenario-driven upstream selection into a fuller policy engine.

## Non-Goals For The Current Stage

- [ ] `mihomo` is not part of the active default baseline. Current day-to-day comparison is intentionally limited to `rust-core + sing-box`.
