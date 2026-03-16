#!/bin/zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CONFIGURATION="${1:-release}"
TARGET="aarch64-apple-ios"
CRATE_NAME="xun-kernel-ffi"
HEADER_BASENAME="XunKernelFFI.h"
PRODUCT_NAME="XunKernelFFI"
ARTIFACT_DIR="$ROOT_DIR/ios/XunKernelPackage/artifacts/apple"
OUTPUT_XCFRAMEWORK="$ARTIFACT_DIR/${PRODUCT_NAME}.xcframework"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

if [[ "$CONFIGURATION" != "debug" && "$CONFIGURATION" != "release" ]]; then
  echo "unsupported configuration: $CONFIGURATION" >&2
  echo "usage: $0 [debug|release]" >&2
  exit 1
fi

if ! command -v cbindgen >/dev/null 2>&1; then
  echo "cbindgen is required to generate ${HEADER_BASENAME}" >&2
  exit 1
fi

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG_PATH="$(xcrun --sdk iphoneos --find clang)"
TARGET_DIR="$TEMP_DIR/target"
INCLUDE_DIR="$TEMP_DIR/include"
LIB_DIR="$TARGET_DIR/$TARGET/$CONFIGURATION"
LIB_PATH="$LIB_DIR/libxun_kernel_ffi.a"
MODULEMAP_PATH="$INCLUDE_DIR/module.modulemap"
GENERATED_HEADER="$INCLUDE_DIR/$HEADER_BASENAME"
STAGING_XCFRAMEWORK="$TEMP_DIR/${PRODUCT_NAME}.xcframework"

mkdir -p "$ARTIFACT_DIR" "$INCLUDE_DIR"

pushd "$ROOT_DIR" >/dev/null

CARGO_HOME="${CARGO_HOME:-$ROOT_DIR/.cargo-local}"
CARGO_TARGET_DIR="$TARGET_DIR"
export CARGO_HOME CARGO_TARGET_DIR SDKROOT="$SDK_PATH"
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="$CLANG_PATH"

BUILD_ARGS=(-p "$CRATE_NAME" --target "$TARGET")
if [[ "$CONFIGURATION" == "release" ]]; then
  BUILD_ARGS+=(--release)
fi

cargo build "${BUILD_ARGS[@]}"

cbindgen \
  --config "$ROOT_DIR/core/xun-kernel-ffi/cbindgen.toml" \
  --crate "$CRATE_NAME" \
  --output "$GENERATED_HEADER" \
  "$ROOT_DIR/core/xun-kernel-ffi"

cat >"$MODULEMAP_PATH" <<'EOF'
module XunKernelFFI {
    header "XunKernelFFI.h"
    export *
}
EOF

xcodebuild -create-xcframework \
  -library "$LIB_PATH" \
  -headers "$INCLUDE_DIR" \
  -output "$STAGING_XCFRAMEWORK" >/dev/null

rm -rf "$OUTPUT_XCFRAMEWORK"
mv "$STAGING_XCFRAMEWORK" "$OUTPUT_XCFRAMEWORK"

plutil -lint "$OUTPUT_XCFRAMEWORK/Info.plist" >/dev/null
file "$OUTPUT_XCFRAMEWORK/ios-arm64/libxun_kernel_ffi.a" >/dev/null

popd >/dev/null

echo "built $OUTPUT_XCFRAMEWORK"
