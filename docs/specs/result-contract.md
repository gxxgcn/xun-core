# Result Contract v1

Each harness run produces:

- `metadata.json`: immutable run metadata, scenario fingerprint, target, timestamps
- `summary.json`: pass/fail status, comparability mode, metric summary, notes
- `logs/`: structured logs and execution traces
- `metrics/`: raw snapshots and normalized metrics
- `prometheus_snapshot.json`: scrape body captured for the latest target in the run
- `docker_stats.json` or `host_stats.json`: summarized runtime resource usage
- `pcap/`: packet capture output when enabled
- `compose-runtime/`: rendered config artifacts used for the run
- `comparison.json`: per-target comparison summary
- `aggregate.json`: 3-run aggregate for real-node scenarios when repeats are enabled

Comparison reports include:

- success rate
- latency p50/p95/p99
- throughput
- dns latency
- active sessions
- cpu and memory
- error rate
- comparability mode and caveats
- parameter set and workload metadata
- download size metadata when the workload is a file download
- aggregate success rate / p50 / p95 / worst failure reason for real-node scenarios
