# Scenario Schema v1

Scenario files are versioned YAML documents under `scenarios/v1/`.

Required top-level fields:

- `id`
- `version`
- `topology`
- `execution`
- `parameter_set`
- `workload`
- `traffic_model`
- `network_profile`
- `rule_profile`
- `dns_profile`
- `observability_profile`
- `assertions`
- `comparability`

Rules:

- The tuple `id + version` is immutable.
- Runtime commands may only choose scenario id, target implementation, run count, and output directory.
- Topology and traffic knobs are fixed inside the scenario document; no ad-hoc CLI overrides.
- `execution.mode` should be `container`, `host`, or `both`.
- `workload.kind` should describe the user-facing workload rather than only the transport, for example `web_page`, `file_download_medium`, `file_download_large`, `dns_burst`.
- Download scenarios should set `workload.download_bytes` explicitly so reports can distinguish the 10MB daily baseline from the 100MB sustained-transfer baseline.
- `parameter_set.name` should be stable enough to compare runs across commits.
- `comparability.mode` must be either `strict` or `relaxed`.
- `comparability.baselines` must list which targets are part of the baseline report.

Targets:

- `rust-core`
- `sing-box`
- `mihomo`
