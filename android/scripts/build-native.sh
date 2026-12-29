#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANDROID_DIR/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
JNI_OUT="$ANDROID_DIR/app/src/main/jniLibs"
KT_OUT="$ANDROID_DIR/app/src/main/kotlin"
GRADLE_FILE="$ANDROID_DIR/app/build.gradle.kts"

# Match the pinned ndkVersion from build.gradle.kts when ANDROID_NDK_HOME is unset.
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  PINNED_NDK="$(sed -n 's/^[[:space:]]*ndkVersion[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$GRADLE_FILE" | head -n 1)"
  if [[ -n "$SDK_ROOT" && -n "$PINNED_NDK" && -d "$SDK_ROOT/ndk/$PINNED_NDK" ]]; then
    export ANDROID_NDK_HOME="$SDK_ROOT/ndk/$PINNED_NDK"
  fi
fi

# Remap host-specific source paths so native .so artifacts are reproducible across machines.
# Use CARGO_ENCODED_RUSTFLAGS (ASCII 0x1f separator) so paths with spaces survive intact.
SEP=$'\x1f'
ENCODED_FLAGS=""
append_flag() {
  local flag="$1"
  if [[ -n "$ENCODED_FLAGS" ]]; then
    ENCODED_FLAGS="${ENCODED_FLAGS}${SEP}${flag}"
  else
    ENCODED_FLAGS="$flag"
  fi
}

if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
  ENCODED_FLAGS="$CARGO_ENCODED_RUSTFLAGS"
elif [[ -n "${RUSTFLAGS:-}" ]]; then
  read -r -a existing_flags <<< "$RUSTFLAGS"
  for flag in "${existing_flags[@]}"; do
    append_flag "$flag"
  done
fi

CARGO_HOME_DIR="${CARGO_HOME:-${HOME:-}/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-${HOME:-}/.rustup}"
append_flag "--remap-path-prefix=${REPO_ROOT}=/workspace"
if [[ -n "$CARGO_HOME_DIR" ]]; then
  append_flag "--remap-path-prefix=${CARGO_HOME_DIR}=/cargo"
fi
if [[ -n "$RUSTUP_HOME_DIR" ]]; then
  append_flag "--remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup"
fi
if SYSROOT_DIR="$(rustc --print sysroot 2>/dev/null)" && [[ -n "$SYSROOT_DIR" ]]; then
  append_flag "--remap-path-prefix=${SYSROOT_DIR}=/rustc-sysroot"
fi

unset RUSTFLAGS
export CARGO_ENCODED_RUSTFLAGS="$ENCODED_FLAGS"

mkdir -p "$JNI_OUT" "$KT_OUT"

echo "Building bastion-mobile-ffi for arm64-v8a and x86_64 (release, target dir: $TARGET_DIR)..."
if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
  echo "Using ANDROID_NDK_HOME=$ANDROID_NDK_HOME"
fi

CARGO_TARGET_DIR="$TARGET_DIR" cargo ndk \
  -t arm64-v8a \
  -t x86_64 \
  -o "$JNI_OUT" \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  build --release --locked -p bastion-mobile-ffi

echo "Generating Kotlin UniFFI bindings..."
rm -rf "$KT_OUT/uniffi"
CARGO_TARGET_DIR="$TARGET_DIR" cargo run --locked \
  --manifest-path "$REPO_ROOT/Cargo.toml" \
  -p bastion-mobile-ffi \
  --features bindgen-cli \
  --bin uniffi-bindgen \
  -- generate \
  --library "$TARGET_DIR/aarch64-linux-android/release/libbastion_mobile_ffi.so" \
  --language kotlin \
  --no-format \
  --out-dir "$KT_OUT"

echo "Generated JNI libraries:"
ls -lh "$JNI_OUT/arm64-v8a/libbastion_mobile_ffi.so" "$JNI_OUT/x86_64/libbastion_mobile_ffi.so"
