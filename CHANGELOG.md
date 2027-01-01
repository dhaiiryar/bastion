# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2027-01-01 (Beta)

### Fixed

- **Website Rule Parsing (#49, `c982911`)**: The Android block editor now splits comma, semicolon, and space-separated website lists into separate rules, matching desktop.
  The shared rule parser rejects combined website lists with a clear error instead of saving an inert rule.
  Existing saved blocks continue to load cleanly.

### Changed

- **Release Workflow (`a9e0184`)**: `.github/workflows/release.yml` now automatically marks `v0.*` tags as beta pre-releases (`Bastion vX.Y.Z (Beta)`).

## [0.2.0] - 2027-01-01 (Beta)

Linux is the verified desktop platform, while macOS and Windows remain unverified on hardware.
Android verification APKs and AAB are currently built unsigned until signing secrets are configured.

### Added

- **Android App (`android/`, `crates/mobile-ffi`)**: Added the on-device Android app (API 36, `versionCode = 3`) with a local `VpnService` DNS sinkhole, DoT/DoH bypass dropping, userspace IPv4/IPv6 TUN relay, Room persistence, Quick Settings tile, weekly schedules, Pomodoro cycles, alarms, and commitment locks.
- **Android Enforcement Modes**: Added a standalone app guard toggle without VPN, opt-in `AccessibilityService` instant app and browser URL blocking, and an opt-in `deviceOwner` product flavor with QR provisioning.
- **Android Onboarding & Plain-English UI**: Added `VpnService` prominent disclosure before consent and simplified screens, onboarding, settings, prompts, and notifications into plain English.
- **Firefox for Android Companion (#42)**: Added an opt-in loopback-only (`127.0.0.1`) companion bridge on Android and the `firefox-android` extension target (`bastion-extension-firefox-android-v0.2.0.xpi`).
- **Encrypted LAN Sync (#44)**: Added opt-in encrypted LAN sync (`crates/sync`) between desktop and Android.
- **JSON Export & Import (#36)**: Added versioned desktop and Android JSON block export and import with lock-weakening protection.
- **Desktop GUI Reminders (#17)**: Added block-start reminders with customizable lead time in `bastion-gui`.
- **Browser Extension Install Prompt (#18)**: Added browser-specific install prompts and persisted grace timers during active website blocks when the extension is missing or disconnected.
- **Release & Store Prep**: Pinned Android toolchains, added reproducible build checks (16 KB ELF alignment, flavor manifest isolation, and API 34-36 emulator QA suite), wired Android APK/AAB artifacts into releases, and added draft F-Droid metadata, Google Play API 36 submission docs, and a privacy policy.

### Fixed

- **CI & Packaging (#35)**: Cleared Rust 1.101 clippy lints and unblocked packaging and Windows CI jobs.
- **Android Reliability**: Persisted and alerted VPN startup failures, prepared VPN on boot, counted only completed upstream DNS replies as forwarded, preserved non-Android app rules when editing blocks, showed the block overlay reliably, ran VPN only when web rules are active, stabilized emulator tests, and fixed nav color, scroll cues, copy, and Quick Settings tile sync.

## [0.1.0] - 2026-12-22 (Beta)

Linux is verified, while macOS and Windows support is currently unverified.

### Added

- **Core (`bastion-core`)**: Domain model, rule matching, weekly schedules, locks, and change policy.
- **IPC (`bastion-ipc`)**: Versioned newline-delimited JSON protocol over Unix domain sockets and Windows named pipes.
- **Daemon (`bastiond`)**: State-owning background service with SQLite persistence and peer credential logging.
- **CLI (`bastionctl`)**: Command-line interface for managing blocks, schedules, locks, allowances, and status.
- **Desktop GUI (`bastion-gui`)**: Desktop application and system tray client built with `iced` and `ksni`, including theme and display scale settings.
- **Lockdown Mode (`pam_bastion.so`)**: Session locker, Linux PAM module, and allowlist enforcement.
- **Productivity Features**: Daily allowances (with background tracking and idle/lock pause), usage statistics, and Pomodoro breaks.
- **Browser Integration (`bastion-nmh` & `extension/`)**: Native messaging host and browser extension for web blocking and allowances.
- **Cross-Platform Support**: Platform backends for Linux, macOS (LaunchDaemon), and Windows (SYSTEM scheduled task).
- **Packaging & Releases**: Systemd unit, `.deb`, `.rpm`, `.tar.gz`, AUR (`bastion`, `bastion-bin`), `install.sh`, and Cosign/GPG signed release verification.

[Unreleased]: https://github.com/dhaiiryar/bastion/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/dhaiiryar/bastion/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/dhaiiryar/bastion/releases/tag/v0.2.0
[0.1.0]: https://github.com/dhaiiryar/bastion/releases/tag/v0.1.0
