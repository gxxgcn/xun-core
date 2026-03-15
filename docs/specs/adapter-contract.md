# Adapter Contract v1

Adapters translate the normalized scenario model into implementation-specific runtime assets.

Input:

- normalized scenario document
- selected target implementation
- output directory for rendered artifacts

Output:

- rendered config file contents
- environment variables for sidecars or compose overlays
- target-specific notes on comparability gaps

Current targets:

- `rust-core`
- `sing-box`
- `mihomo`
