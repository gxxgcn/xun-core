# Metrics Naming v1

Metric families:

- `system_*`: process and container resource metrics
- `flow_*`: connection and protocol level counters
- `pipeline_*`: packet pipeline stage counters, bytes, durations, drop reasons
- `session_*`: session lifecycle, latency decomposition, and cleanup metrics
- `dns_*`: cache hit ratio, upstream lookup latency, and error classification
- `transport_*`: upstream handshake, retries, and protocol-specific transfer metrics
- `adapter_*`: ingress adapter counters for SOCKS, DNS, Linux TUN, and future PacketTunnel bridges

Required labels:

- `target`
- `scenario_id`
- `stage` for pipeline metrics
- `reason` for failures and drops
- `protocol`

Recommended correlation identifiers in logs:

- `session_id`
- `connection_id`
- `workload_kind`
- `parameter_set`
