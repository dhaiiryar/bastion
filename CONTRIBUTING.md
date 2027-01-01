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

## Automated Releases (Release PR)

Pushes to `main` run `.github/workflows/release-pr.yml` using `.github/scripts/release_pr.py`.
It analyzes Conventional Commits since the latest `v*.*.*` tag and opens or updates a single `release/next` pull request titled `chore(release): prepare vX.Y.Z`.

### Version Bump Rules

- All `0.x.y` versions are Beta pre-releases.
- Before `1.0.0`, `feat`, `!`, and `BREAKING CHANGE` bump the minor version (`0.2.1` to `0.3.0`), while `fix` and `perf` bump the patch version (`0.2.1` to `0.2.2`).
- At `1.0.0` and above, `!` and `BREAKING CHANGE` bump major, `feat` bumps minor, and `fix` or `perf` bump patch.
- Moving to `1.0.0` is manual.
- When preparing `v1.0.0` manually, update the beta banner in `README.md` yourself because automation skips changing it outside `0.x.y`.
- Types such as `docs`, `ci`, `chore`, `test`, `refactor`, `style`, and `build` do not trigger a Release PR.

### What Happens on Merge

Merge the Release PR using **squash** or **rebase**, never a merge commit.
`main` requires linear history and the tag trigger expects the commit subject `chore(release): prepare vX.Y.Z`.
Because the Release PR commits are authored by `github-actions[bot]`, the `main` ruleset (`require_extra_approval_for_unattributed_changes`) may require an extra approval before merging.
Merging the Release PR creates the annotated tag `vX.Y.Z` on `main` and dispatches `.github/workflows/release.yml` for that tag.
All version pins, `CHANGELOG.md`, `README.md`, F-Droid metadata, and the Fastlane Android changelog are updated together in the PR.

### One-Time `RELEASE_PR_TOKEN` Setup

GitHub blocks pull requests opened with the default `GITHUB_TOKEN` from triggering CI checks.
To let all 6 required CI checks run automatically on the Release PR, create a fine-grained personal access token scoped to this repository with **Contents: Read and write** and **Pull requests: Read and write**.
Save it as the `RELEASE_PR_TOKEN` repository secret under Settings > Secrets and variables > Actions.
If `RELEASE_PR_TOKEN` is missing, the workflow skips opening the PR and writes setup instructions to the job summary without failing `main`.
