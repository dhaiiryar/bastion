# F-Droid Inclusion, Dependency Audit, and Android Developer Verification

This document covers Bastion Android's F-Droid metadata layout, reproducible build recipe, transitive dependency and license audit, and Google's 2027 Android Developer Verification (`adi-registration.properties`) steps.

> **No external submission rule:** Do not submit `packaging/fdroid/app.bastion.mobile.yml` to `fdroiddata`, upload APKs, or register certificates in Google Play Console or Android Developer Console without separate explicit approval from the project owner.

## Fastlane metadata layout

F-Droid and IzzyOnDroid read store metadata directly from `fastlane/metadata/android/en-US/`:

| Path | Limit / format | Current value |
| --- | --- | --- |
| `fastlane/metadata/android/en-US/title.txt` | Plain text, max 30 chars | `Bastion: Site & App Blocker` (27 chars) |
| `fastlane/metadata/android/en-US/short_description.txt` | Plain text, max 80 chars | 75 chars |
| `fastlane/metadata/android/en-US/full_description.txt` | Plain text, max 4,000 chars | Matches `docs/google-play-submission.md` plus JSON export/import |
| `fastlane/metadata/android/en-US/changelogs/2.txt` | Plain text, max 500 chars | Matches `versionCode = 2` in `android/app/build.gradle.kts` |
| `fastlane/metadata/android/en-US/images/icon.png` | 512 × 512 PNG, max 1,024 KB | Lanczos-scaled from `android/app/src/main/res/drawable-nodpi/bastion_emblem.png` (256 KB) |
| `fastlane/metadata/android/en-US/images/phoneScreenshots/` | PNG/JPEG screenshots | Directory tracked via `.gitkeep`; populate with release screenshots before submission |

When bumping `versionCode` in `android/app/build.gradle.kts`, add a matching `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt` file and verify everything with:

```bash
python3 android/scripts/check-fdroid-metadata.py
```

## Draft `fdroiddata` recipe and pinned toolchain

The draft recipe lives at [packaging/fdroid/app.bastion.mobile.yml](../packaging/fdroid/app.bastion.mobile.yml).
It stays aligned with the repository's reproducibility pins:

| Component | Pinned value | Source of truth |
| --- | --- | --- |
| License | `GPL-3.0-only` | `Cargo.toml`, `LICENSE` |
| Rust toolchain | `1.99.1` (`aarch64-linux-android`, `x86_64-linux-android`) | `rust-toolchain.toml` |
| `cargo-ndk` | `4.1.2` (`--locked`) | Resolved in Android CI run `52565081437` (`.github/workflows/ci.yml` and `.github/workflows/release.yml` currently install unpinned `tool: cargo-ndk`) |
| Android NDK | `29.0.14206865` (16 KB ELF alignment default) | `android/app/build.gradle.kts` |
| Gradle | `9.3.1` (AGP `9.1.1`) | `android/gradle/wrapper/gradle-wrapper.properties` |
| APK metadata block | `includeInApk = false`, `includeInBundle = false` | `android/app/build.gradle.kts` |
| Native `.so` packaging | `useLegacyPackaging = false` (uncompressed, 16 KB aligned) | `android/app/build.gradle.kts` |
| Signing fallback | Unsigned (`app-standard-release-unsigned.apk`) when `BASTION_KEYSTORE_*` vars are unset | `android/app/build.gradle.kts` |

### Offline-safe build and path remapping

The recipe splits network-enabled preparation (`prebuild`) from isolated compilation (`build`):

1. `prebuild` installs Rust `1.99.1`, installs `cargo-ndk` `4.1.2` with `--locked`, and runs `cargo fetch --locked` for both the host (`uniffi-bindgen`) and both Android ABIs (`aarch64-linux-android`, `x86_64-linux-android`).
2. `build` exports `ANDROID_NDK_HOME=$$NDK$$`, `CARGO_NET_OFFLINE=true`, `CARGO_INCREMENTAL=0`, and `SOURCE_DATE_EPOCH` from the tagged commit timestamp.
3. `build` unsets all four `BASTION_KEYSTORE_*` / `BASTION_KEY_*` environment variables so no signing secrets can affect the output.
4. `build` sets `CARGO_ENCODED_RUSTFLAGS` (ASCII `0x1f`-delimited) with the same `--remap-path-prefix` mappings used in `android/scripts/build-native.sh`:
   - repository root -> `/workspace`
   - `CARGO_HOME` -> `/cargo`
   - `RUSTUP_HOME` -> `/rustup`
   - `rustc` sysroot -> `/rustc-sysroot`
5. `build` runs `android/scripts/build-native.sh`, checks 16 KB ELF alignment on `app/src/main/jniLibs`, runs `./gradlew --no-daemon :app:assembleStandardRelease` (omitting `--offline` so Gradle resolves task-time Maven/KSP artifacts and AGP transforms, matching `fdroidserver` `gradle: yes` handling while Rust stays strictly offline), and re-checks 16 KB ELF alignment on `app/build/outputs/apk/standard/release/app-standard-release-unsigned.apk`.

For reproducible upstream-signed verification (`Binaries:` in `fdroiddata`), wait until `v0.2.0` ships with the permanent release keystore (see [docs/android-release.md](android-release.md)) and confirm byte-for-byte parity using `fdroid build --test` or `diffoscope` before proposing `fdroiddata` inclusion.
Before submitting externally, update `commit`, `versionName`, `versionCode`, `CurrentVersion`, and `CurrentVersionCode` in `packaging/fdroid/app.bastion.mobile.yml` from the current `main` draft (`0.1.0-mvp`, `versionCode = 2`) to the first tagged Android release (`v0.2.0`+).

## Transitive dependency and license audit

The audit below reflects `main` at `2dfae2d` (`android/app/build.gradle.kts`, `Cargo.lock`, and `crates/mobile-ffi/Cargo.toml`):

### Android Gradle runtime and compile POM graph

- **Direct and transitive artifacts resolved:** 118 (Compose BOM `2025.12.00`), 0 unresolved.
- **License breakdown:**
  - 117 artifacts under Apache License 2.0 (`110` "The Apache Software License, Version 2.0", `4` "Apache-2.0", `3` "The Apache License, Version 2.0").
  - 1 artifact dual-licensed `LGPL-2.1-or-later; Apache-2.0` (`net.java.dev.jna:jna:5.19.1`).
- **Build-time plugins and annotation processor verified:**
  - `androidx.room:room-compiler:2.8.5` (Apache-2.0)
  - `com.google.devtools.ksp:symbol-processing-gradle-plugin:2.2.10-2.0.2` (Apache-2.0)
  - `com.android.tools.build:gradle:9.1.1` (Apache-2.0)
  - `org.jetbrains.kotlin:kotlin-compose-compiler-plugin:2.2.10` (Apache-2.0)
  - `org.jetbrains.kotlin:kotlin-serialization:2.2.10` (Apache-2.0)
- **Proprietary SDK scan:** 0 matches for `play-services`, `firebase`, `gms`, `hms`, `crashlytics`, `sentry`, `analytics`, `admob`, or `billing` in both Maven coordinates and source files.

### Rust `bastion-mobile-ffi` transitive graph (`Cargo.lock`)

- **`aarch64-linux-android` (runtime + build):** 137 crates, 0 missing SPDX licenses.
- **`x86_64-linux-android` (runtime + build):** 138 crates, 0 missing SPDX licenses.
- **Host with `--features bindgen-cli` (`uniffi-bindgen`):** 214 crates, 0 missing SPDX licenses.
- All crates are licensed under `GPL-3.0-only` (Bastion workspace crates) or GPL-3.0-compatible permissive/weak-copyleft licenses (`MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `Unicode-3.0`, `MPL-2.0`, `BSD`/`0BSD`, `ISC`, `Zlib`, `Unlicense`, and `LGPL-2.1-or-later` dual options).
- Source scan across `crates/mobile-ffi/` and `crates/core/src/` found zero `SystemTime`, `Utc::now`, `file!()`, `CARGO_MANIFEST_DIR`, or `OUT_DIR` macro usages that would inject non-deterministic timestamps or host paths.

## Android Developer Verification (2027) and `adi-registration.properties`

Google's 2027 Android Developer Verification rollout links package IDs (`app.bastion.mobile`) to verified signing certificate SHA-256 fingerprints for apps installed outside Google Play (including GitHub direct APKs and F-Droid builds).

### Exact file placement

Place the console-issued ownership challenge file inside the Android app module's `assets/` directory:

```text
android/app/src/main/assets/adi-registration.properties
```

Create `android/app/src/main/assets/` when the project owner obtains the real file from Google Play Console or Android Developer Console.
Do **not** commit placeholder or fabricated `adi-registration.properties` content beforehand.
Once issued by Google, the file is a public package-ownership token (not a private signing key) and may be committed to Git so official release builds and F-Droid source builds bundle it automatically at `assets/adi-registration.properties` inside the APK.

### Certificate SHA-256 fingerprint registration steps

Perform these steps only after separate owner approval and once the permanent release keystore (and, if applicable, F-Droid signing key) exist:

1. **Extract the GitHub direct-APK release certificate SHA-256 fingerprint** (from the signed APK or keystore):
   ```bash
   apksigner verify --print-certs bastion-android-vX.Y.Z.apk | grep "SHA-256"
   # Or directly from the release keystore:
   keytool -list -v -keystore bastion-release.jks -alias bastion-release | grep "SHA256:"
   ```
2. **Determine which F-Droid signing certificate applies:**
   - **Reproducible upstream-signed builds (`Binaries:` enabled):** F-Droid verifies your build from source and redistributes your upstream-signed APK, so the certificate SHA-256 matches your release keystore from step 1.
   - **F-Droid-signed builds (no `Binaries:`):** After F-Droid publishes the first signed build, extract F-Droid's certificate SHA-256 from the downloaded F-Droid APK using `apksigner verify --print-certs <fdroid.apk> | grep "SHA-256"`.
3. **Register `app.bastion.mobile` and each active SHA-256 fingerprint** inside Google Play Console or Android Developer Console:
   - Register the direct-APK release key SHA-256.
   - If F-Droid signs with its own key instead of distributing your reproducible APK, also add F-Droid's signing certificate SHA-256 (note that Google verifies ownership per certificate when requested).
   - If using Google Play App Signing with a separate Play-managed App Signing Key (see [docs/android-release.md](android-release.md)), keep records of all distinct channel fingerprints because users cannot upgrade in place across different signing certificates.
4. **Place and ship `adi-registration.properties`:**
   - Save Google's issued file to `android/app/src/main/assets/adi-registration.properties`.
   - Build and publish the next release tag so the APK contains `assets/adi-registration.properties`.
   - Confirm ownership verification succeeds in the console.
5. **Keep fingerprints documented and synchronized:** Update release notes whenever a signing channel is added or rotated.
