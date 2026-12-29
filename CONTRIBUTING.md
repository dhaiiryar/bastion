# Contributing to Bastion

Thank you for your interest in contributing to Bastion!
Contributions of bug reports, documentation improvements, and code changes are welcome.
By contributing, you agree that your contributions will be licensed under the GNU General Public License v3.0 only (`GPL-3.0-only`), as stated in [LICENSE](LICENSE).

## Prerequisites

- **Rust**: Toolchain pinned to `1.99.1` by `rust-toolchain.toml` with `rustfmt` and `clippy` (MSRV `1.90`, edition `2024`).
- **Node.js & pnpm** (for the browser extension): Node.js `22` and `pnpm` `12`.

## Repository Layout

- `crates/core`: Pure domain model, rule matching, weekly schedules, locks, and change policy (no I/O).
- `crates/ipc`: Versioned newline-delimited JSON protocol and async Unix-socket / Windows named-pipe helpers.
- `crates/platform`, `crates/platform-common`, `crates/platform-linux`, `crates/platform-macos`, `crates/platform-windows`: Platform abstraction and OS-specific enforcement backends.
- `crates/daemon`: `bastiond`, the state-owning daemon with SQLite persistence.
- `crates/cli`: `bastionctl`, the command-line client for `bastiond`.
- `crates/gui`: `bastion-gui`, desktop GUI and system tray client built with `iced` and `ksni`.
- `crates/nmh`: `bastion-nmh`, browser native messaging host.
- `crates/pam`: `pam_bastion.so`, Linux PAM module for Lockdown mode.
- `crates/mobile-ffi`: UniFFI bridge exposing `bastion-core`, DNS/DoT/DoH filtering, and userspace IPv4/IPv6 TUN relay for Android.
- `android/`: Android MVP app (Kotlin, Jetpack Compose, Room, API 36).
- `extension/`: Browser extension (TypeScript, esbuild, Vitest).
- `packaging/`: Systemd unit, `.deb`/`.rpm`/tarball/AUR scripts, macOS LaunchDaemon, Windows installer, and packaging tests.
- `docs/`: Project documentation.

## Building and Running Checks

Run the same checks that CI runs before opening a pull request.

### Rust (Linux)

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Rust (macOS and Windows)

Exclude the Linux-only `bastion-pam` and `bastion-platform-linux` crates:

```bash
cargo clippy --workspace --exclude bastion-pam --exclude bastion-platform-linux --all-targets -- -D warnings
cargo test --workspace --exclude bastion-pam --exclude bastion-platform-linux
```

### Browser Extension

```bash
cd extension
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm run build
pnpm test
```

### Packaging Tests

```bash
./packaging/tests/test-packaging.sh
```

## Coding Conventions

- Format Rust code with `cargo fmt` (configured by `rustfmt.toml`).
- `unsafe_code` is forbidden at the workspace level (`unsafe_code = "forbid"` in `Cargo.toml`), with intentional `unsafe_code = "deny"` overrides in `crates/pam/Cargo.toml` and `crates/platform-linux/Cargo.toml`.
- Workspace lints enable `clippy::pedantic` as warnings; CI treats warnings as errors (`-D warnings`).
- In Markdown files, put each full sentence on its own line so diffs stay readable.

## Pull Request Workflow

1. Fork the repository and create a feature or bugfix branch from `main`.
2. Make focused, well-tested changes.
3. Run the relevant formatting, linting, and test suites locally.
4. Open a pull request against `main` with a clear description of the change and how it was tested.
