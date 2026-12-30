# Android Reproducibility, Signing, and Release Guide

This document describes how Bastion builds reproducible Android binaries, validates release versions, manages signing credentials, enrolls with Google Play App Signing, and rolls out direct GitHub APKs.

## Reproducibility pins and packaging policy

- **Rust toolchain (`rust-toolchain.toml`)**: Pinned to exact version `1.99.1` (meeting the workspace MSRV `1.90` and edition `2024`).
  Both `.github/workflows/ci.yml` and `.github/workflows/release.yml` pass `toolchain: 1.99.1` explicitly so runners install a single pinned compiler.
- **Android NDK (`android/app/build.gradle.kts`)**: Pinned explicitly to `ndkVersion = "29.0.14206865"` (NDK r29).
  NDK r29 defaults to 16 KB (`0x4000`) ELF `PT_LOAD` alignment and is preinstalled on GitHub Actions `ubuntu-24.04` runners.
- **Path remapping (`android/scripts/build-native.sh`)**: Passes `--locked` to `cargo ndk` and `uniffi-bindgen`, and exports `CARGO_ENCODED_RUSTFLAGS` with `--remap-path-prefix` for the repository root (`/workspace`), `CARGO_HOME` (`/cargo`), `RUSTUP_HOME` (`/rustup`), and the `rustc` sysroot (`/rustc-sysroot`).
  Using ASCII unit-separator delimiting (`0x1f`) keeps paths containing spaces intact without corrupting flags.
- **Dependency metadata (`dependenciesInfo`)**: `includeInApk = false` and `includeInBundle = false` omit Google Play's encrypted dependency metadata block so APKs remain reproducible and compatible with F-Droid verification.
- **16 KB uncompressed JNI libraries**: `packaging.jniLibs.useLegacyPackaging = false` keeps native `.so` libraries uncompressed and 16 KB page-aligned inside the APK for API 36.
  `android/scripts/check-elf-alignment.sh` verifies every `PT_LOAD` segment in every `.so` inside the APK and under `android/app/src/main/jniLibs` has alignment `>= 0x4000` and divisible by `0x4000`.
- **R8 shrinking (`isMinifyEnabled = false`)**: Kept disabled until explicit keep rules for JNA (`com.sun.jna.**`) and generated UniFFI bindings (`uniffi.**`) are verified in release instrumented tests.
  Enabling R8 without verified keep rules can strip reflective JNI symbols and crash at runtime with `UnsatisfiedLinkError` or `NoClassDefFoundError`.

## Local verification commands

Build the Rust native libraries and UniFFI Kotlin bindings (requires `cargo-ndk`, `aarch64-linux-android`, `x86_64-linux-android`, and NDK `29.0.14206865`):

```bash
./android/scripts/build-native.sh
```

Run Android unit tests, lint, and unsigned release APK builds for both flavors (requires JDK 17 and Android SDK):

```bash
(cd android && ./gradlew --no-daemon :app:testStandardDebugUnitTest :app:testDeviceOwnerDebugUnitTest :app:lintStandardDebug :app:lintDeviceOwnerDebug :app:assembleStandardRelease :app:assembleDeviceOwnerRelease)
./android/scripts/check-elf-alignment.sh android/app/build/outputs/apk/standard/release/*.apk android/app/build/outputs/apk/deviceOwner/release/*.apk android/app/src/main/jniLibs
python3 android/scripts/check-flavor-manifests.py \
  --standard-apk android/app/build/outputs/apk/standard/release/app-standard-release-unsigned.apk \
  --device-owner-apk android/app/build/outputs/apk/deviceOwner/release/app-deviceOwner-release-unsigned.apk
```

Run the self-contained Python test suite for Android version validation, ELF alignment checking, signing-secret handling, `build-native.sh` flag remapping, and workflow contracts (no JDK or NDK required):

```bash
python3 android/scripts/test-android-release-scripts.py
```

## Release keystore and GitHub Actions secrets

Generate a permanent release keystore offline on a trusted machine and store an encrypted backup in at least two separate offline locations.
Losing the signing keystore prevents shipping in-place updates to existing direct-APK installs.

```bash
keytool -genkeypair -v \
  -keystore bastion-release.jks \
  -storetype PKCS12 \
  -alias bastion-release \
  -keyalg RSA \
  -keysize 4096 \
  -validity 10000
```

Encode the keystore to a single-line base64 string (do not commit the `.jks` file or its base64 output):

```bash
base64 < bastion-release.jks | tr -d '\n'
```

Save these four secrets under GitHub repository **Settings > Secrets and variables > Actions**:

| Secret name | Value |
| --- | --- |
| `BASTION_KEYSTORE_BASE64` | Single-line base64 encoding of `bastion-release.jks` |
| `BASTION_KEYSTORE_PASSWORD` | Keystore password |
| `BASTION_KEY_ALIAS` | Key alias (for example `bastion-release`) |
| `BASTION_KEY_PASSWORD` | Key password (same as keystore password for PKCS12) |

In `.github/workflows/release.yml`, `android/scripts/prepare-signing.sh` enforces strict secret handling:

- **All four secrets set**: Decodes the keystore to `$RUNNER_TEMP/android-signing/bastion-release.jks` with mode `0600`, builds and signs both release APKs (standard and deviceOwner) and the standard AAB, verifies them with `apksigner verify` and `jarsigner -verify`, stages `bastion-android-v<version>.apk`, `bastion-android-v<version>-device-owner.apk`, and `bastion-android-v<version>.aab`, and removes the temporary keystore directory in an `if: always()` cleanup step.
- **Zero secrets set**: Cleanly falls back to an unsigned verification build, staging `bastion-android-v<version>-unsigned.apk`, `bastion-android-v<version>-device-owner-unsigned.apk`, and `bastion-android-v<version>-unsigned.aab` so release automation stays verifiable before signing secrets exist.
- **Partial secrets (1 to 3 set)**: Fails immediately and names the missing secret variables without printing any secret value.

`android/app/build.gradle.kts` applies the same partial-configuration check locally if `BASTION_KEYSTORE_PATH` is set without all three accompanying environment variables.

## Google Play App Signing and Upload Key enrollment

Google Play App Signing separates two keys:

- **App Signing Key**: Used to sign the APKs Play delivers to users.
- **Upload Key**: Used by you or CI to sign AABs uploaded to Play Console.

Choose one enrollment path before your first public Play upload:

1. **Enroll your existing release keystore as the Upload Key (Play-managed App Signing Key)**:
   Let Google generate the App Signing Key in Play Console under **Setup > App signing**, and register your `bastion-release.jks` certificate as the Upload Key.
   Play strips your upload signature and re-signs distributed APKs with Google's App Signing Key.
   Because Google's App Signing Key differs from `bastion-release.jks`, users cannot upgrade in place between GitHub direct APKs and Google Play builds without uninstalling first.
2. **Export your existing release keystore as the App Signing Key (recommended for cross-channel upgrades)**:
   Choose **Export and upload a key from Java keystore** during Play App Signing setup and export `bastion-release.jks` with Google's `pepk.jar` tool as shown in Play Console.
   This keeps the signing certificate identical across GitHub direct APKs and Google Play installs so users can switch channels without losing local rules or schedules.
   You can then either keep using `bastion-release.jks` as the Upload Key or enroll a separate Upload Key strictly for Play Console uploads.

For F-Droid packaging, Fastlane metadata, the GPL-3.0-only dependency audit, and Google's 2027 Android Developer Verification `adi-registration.properties` placement and fingerprint steps, see [docs/android-fdroid.md](android-fdroid.md).

## Direct-APK rollout checklist

Before pushing a release tag `vX.Y.Z`:

1. Bump the workspace version in `Cargo.toml`, `extension/package.json`, `extension/build.mjs`, `packaging/rpm/bastion.spec`, and `packaging/aur/**`.
2. Update `android/app/build.gradle.kts`:
   - Set `versionName = "X.Y.Z"` to match the tag without the leading `v`.
   - Increment `versionCode` to an integer strictly greater than the latest prior `v*.*.*` tag that contains `android/app/build.gradle.kts`.
3. Confirm the release helper tests and Android CI job are green on the release commit:
   - `python3 android/scripts/test-android-release-scripts.py` passes.
   - `:app:testStandardDebugUnitTest`, `:app:testDeviceOwnerDebugUnitTest`, `:app:lintStandardDebug`, `:app:lintDeviceOwnerDebug`, `:app:assembleStandardRelease`, and `:app:assembleDeviceOwnerRelease` pass.
   - `check-flavor-manifests.py` confirms the `standard` APK omits `BIND_DEVICE_ADMIN` and DPC components while the `deviceOwner` APK includes them.
   - `check-elf-alignment.sh` confirms `>= 0x4000` (16 KB) `PT_LOAD` alignment on every `.so` inside each release APK.
   - If the pinned NDK ever produces a library below 16 KB alignment, stop the release and do not merge or tag until fixed.
4. Confirm the four `BASTION_KEYSTORE_*` / `BASTION_KEY_*` secrets are configured if publishing a signed release; otherwise expect `-unsigned.apk`, `-device-owner-unsigned.apk`, and `-unsigned.aab` verification outputs.
5. Push tag `vX.Y.Z` (or run `workflow_dispatch` on `.github/workflows/release.yml` with the tag) and wait for `validate-version`, `build-android`, and `release` to finish.
6. Verify the downloaded release assets locally before announcing the rollout:
   - Verify `SHA256SUMS` with `cosign verify-blob` and `sha256sum -c SHA256SUMS --ignore-missing`.
   - Verify both APK signatures with `apksigner verify --print-certs bastion-android-vX.Y.Z.apk` and `apksigner verify --print-certs bastion-android-vX.Y.Z-device-owner.apk`, and confirm both SHA-256 certificate digests match your backed-up release key.
   - Install `bastion-android-vX.Y.Z.apk` on a test device (and test an in-place upgrade over the previous signed version) to confirm rules, schedules, and VPN state survive intact.
   - Install `bastion-android-vX.Y.Z-device-owner.apk` on a spare factory-reset Android 15 or 16 device when verifying Device Owner provisioning and release.
7. Upload `bastion-android-vX.Y.Z.aab` to the Google Play internal or closed test track and record the new `versionCode` in the release notes.
