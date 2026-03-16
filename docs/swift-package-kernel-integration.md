# Swift Package Kernel Integration

This repository now exposes a dedicated iOS-local Swift Package at `ios/XunKernelPackage`.
The package product and Swift module remain named `XunKernel` for integration into `PacketTunnel`.

## Layout

- `ios/XunKernelPackage/Package.swift`
  Declares the local Swift package, the public `XunKernel` library product, and the `XunKernelFFI` binary target used on iOS.
- `ios/XunKernelPackage/Sources/XunKernel/`
  Swift thin wrapper around the C ABI plus the structured Swift config model.
- `ios/XunKernelPackage/artifacts/apple/XunKernelFFI.xcframework/`
  Prebuilt Rust kernel binary that SwiftPM links on iOS.
- `core/xun-kernel-ffi/`
  Rust FFI crate that converts C structs into `core-engine::CoreConfig` and exports the lifecycle ABI.
- `scripts/build_apple_kernel.sh`
  Builds the Rust static library for `aarch64-apple-ios`, generates the header with `cbindgen`, and packages the final `xcframework`.

## Binary Artifact Contract

- `ios/XunKernelPackage/artifacts/apple/XunKernelFFI.xcframework`

Generate or refresh the artifact with:

```sh
./scripts/build_apple_kernel.sh debug
./scripts/build_apple_kernel.sh release
```

The script expects `cbindgen`, a working Rust Apple target toolchain, and Xcode command line tools.
It replaces the existing `xcframework` atomically.

## FFI Surface

The exported lifecycle ABI now includes:

- `xun_kernel_create`
- `xun_kernel_start`
- `xun_kernel_stop`
- `xun_kernel_destroy`
- `xun_kernel_last_error_message`

The packet and callback APIs are available through the same C ABI:

- `xun_kernel_write_packets`
- `xun_kernel_read_packets`
- `xun_kernel_set_packet_callback`
- `xun_kernel_set_event_callback`

Configuration crosses the boundary as a fully structured C model, not JSON.
`KernelConfig` in Swift mirrors the current `CoreConfig` shape and is copied into Rust during `xun_kernel_create`.
Lifecycle calls return integer status codes and expose detailed error messages through `xun_kernel_last_error_message`.

The current structured config surface covers:

- listeners
- tun
- upstream and proxy node
- dns servers, policy, rules, fake-ip, and fallback settings
- routes
- experiment tags

## PacketTunnel Wiring

`ios/Xun/XunTunnel/PacketTunnelProvider.swift` is the first consumer.
The current implementation does four things:

1. Loads the shared App Group tunnel configuration from `xun-tunnel-config.json`.
2. Builds a structured `KernelConfig` in Swift and starts the Rust kernel runtime.
3. Installs event and packet callbacks on the FFI backend.
4. Applies `NEPacketTunnelNetworkSettings` with DNS and PAC-based proxy settings for the local kernel listeners.

`sleep`, `wake`, and `stopTunnel` are wired to the same `KernelHandle` lifecycle.
Full raw packet translation from `NEPacketTunnelFlow` is still deferred to the next phase.

## Current Status

Completed in this phase:

- Rust lifecycle FFI crate
- in-process SOCKS / DNS / packet listeners started by the FFI runtime
- automatic `xcframework` generation into `XunKernelPackage`
- Swift linkage to the real binary artifact
- Swift `KernelConfig` to C FFI conversion
- Swift `TunnelConfiguration` App Group persistence
- host app manager install / start / stop flow
- `PacketTunnelProvider` configuration-driven startup

Deferred to the next phase:

- full raw `NEPacketTunnelFlow` packet ingress and egress translation
- simulator and macOS slices
