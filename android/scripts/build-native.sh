#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANDROID_DIR/.." && pwd)"
JNI_OUT="$ANDROID_DIR/app/src/main/jniLibs"
KT_OUT="$ANDROID_DIR/app/src/main/kotlin"

mkdir -p "$JNI_OUT" "$KT_OUT"

echo "Building bastion-mobile-ffi for arm64-v8a and x86_64 (release)..."
cargo ndk \
  -t arm64-v8a \
  -t x86_64 \
  -o "$JNI_OUT" \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  build --release -p bastion-mobile-ffi

echo "Generating Kotlin UniFFI bindings..."
rm -rf "$KT_OUT/uniffi"
cargo run \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  -p bastion-mobile-ffi \
  --features bindgen-cli \
  --bin uniffi-bindgen \
  -- generate \
  --library "$REPO_ROOT/target/aarch64-linux-android/release/libbastion_mobile_ffi.so" \
  --language kotlin \
  --no-format \
  --out-dir "$KT_OUT"

echo "Generated JNI libraries:"
ls -lh "$JNI_OUT/arm64-v8a/libbastion_mobile_ffi.so" "$JNI_OUT/x86_64/libbastion_mobile_ffi.so"
