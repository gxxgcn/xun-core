# Kernel Engine API v1

The Rust core is library-first. Platform adapters translate platform-specific ingress into engine events and map engine actions back to sockets, TUN devices, or PacketTunnel bridges.

Primary inputs:

- `IngressPacket`
- `IngressDatagram`
- `IngressStreamOpen`
- `IngressStreamData`
- `IngressStreamClose`
- `DnsQuery`

Primary outputs:

- `EmitPacket`
- `EmitDatagram`
- `OpenUpstreamStream`
- `WriteUpstreamStream`
- `CloseSession`
- `ObservationEvent`

Required context fields:

- `session_id`
- `ingress_kind`
- `protocol`
- `route_decision`
- `upstream_mode`
- `experiment tags`

The API must not expose:

- Swift or NetworkExtension types
- raw platform file descriptors
- Docker-specific or CLI-specific details
