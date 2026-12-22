# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/dhaiiryar/bastion/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/dhaiiryar/bastion/releases/tag/v0.1.0
