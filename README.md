# Bastion

A Cold Turkey-style distraction blocker for Linux written in Rust.
The licence is not yet finalised.

## Workspace layout

- `crates/core`: Pure domain model, rule matching, weekly schedules, locks, and change policy (no I/O).
- `crates/ipc`: Versioned newline-delimited JSON protocol and async Unix-socket helpers.
- `crates/daemon`: `bastiond`, the state-owning daemon with SQLite persistence and `SO_PEERCRED` peer logging.
- `crates/cli`: `bastionctl`, the command-line client for `bastiond`.
- `crates/gui`: `bastion-gui`, desktop GUI and system tray client built with `iced` and `ksni`.
- `packaging/systemd/bastiond.service`: Systemd unit template with `Restart=always` and `RefuseManualStop=yes`.

## Build and test

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Running in development mode

When started as an unprivileged user, `bastiond` defaults to `$XDG_RUNTIME_DIR/bastiond.sock` and `$XDG_DATA_HOME/bastiond/state.db`.
You can also override both paths with `--socket` and `--db` (or `BASTIOND_SOCKET` and `BASTIOND_DB`).

Start the daemon in one terminal:

```bash
cargo run --bin bastiond -- --socket /tmp/bastiond-dev.sock --db /tmp/bastiond-dev.db
```

Drive it with `bastionctl` from another terminal:

```bash
export BASTIOND_SOCKET=/tmp/bastiond-dev.sock

cargo run --bin bastionctl -- status
cargo run --bin bastionctl -- block add social --web reddit.com --web "*.x.com" --web youtube.com/shorts
cargo run --bin bastionctl -- block list
cargo run --bin bastionctl -- lock timer social 1h
cargo run --bin bastionctl -- block disable social   # rejected while locked
cargo run --bin bastionctl -- status --json
```

Or launch the desktop GUI and system tray client against the same socket:

```bash
cargo run --bin bastion-gui -- --socket /tmp/bastiond-dev.sock
```

Pass `--start-minimized` to start in the system tray without opening the main window until toggled from the tray menu.

## Installation

### Quick install (Ubuntu, Debian, Fedora, openSUSE, and other Linux distributions)

```bash
curl -fsSL https://raw.githubusercontent.com/dhaiiryar/bastion/main/packaging/install.sh | sh
```

The installer detects your distribution and architecture and installs the matching `.deb`, `.rpm`, or `.tar.gz` release asset.
It always verifies the downloaded artifact's SHA-256 checksum against `SHA256SUMS` and checks the Cosign or GPG signature when available.
Pass `--verify-signature` to require cryptographic signature verification:

```bash
curl -fsSL https://raw.githubusercontent.com/dhaiiryar/bastion/main/packaging/install.sh | sh -s -- --verify-signature
```

### Arch Linux (AUR)

Arch Linux packaging files live under `packaging/aur/` (`bastion` builds from source, and `bastion-bin` installs the prebuilt release tarball).

```bash
# Build from source
(cd packaging/aur && makepkg -si)

# Install prebuilt binary package
(cd packaging/aur/bastion-bin && makepkg -si)
```

### Verifying signed releases

Each release publishes `SHA256SUMS`, a Cosign signature bundle (`SHA256SUMS.bundle`), and optionally an ASCII-armored GPG signature (`SHA256SUMS.asc`).
Verify `SHA256SUMS` with Cosign before checking the downloaded package checksum:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.bundle \
  --certificate-identity "https://github.com/dhaiiryar/bastion/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

### Uninstalling

Package removal hooks (`prerm`, RPM `%preun`, Arch `pre_remove`, and `install.sh --uninstall`) run `bastiond --check-locks` and refuse removal while any Bastion lock is active.
Once all locks have expired or been unlocked, uninstall using the installer script or your system package manager:

```bash
curl -fsSL https://raw.githubusercontent.com/dhaiiryar/bastion/main/packaging/install.sh | sh -s -- --uninstall
```

You can also remove the package directly with `sudo apt remove bastion`, `sudo dnf remove bastion`, `sudo zypper remove bastion`, or `sudo pacman -R bastion`.

## Packaging

Build the workspace release binaries and browser extension bundles before creating packages:

```bash
cargo build --release --locked --workspace
(cd extension && pnpm install --frozen-lockfile && pnpm run build)
```

Build `.deb`, `.rpm`, and `.tar.gz` artifacts into `dist/`:

```bash
./packaging/deb/build-deb.sh
./packaging/rpm/build-rpm.sh
./packaging/scripts/build-tarball.sh
```

Run the self-contained packaging test suite (requires no root privileges or network access):

```bash
./packaging/tests/test-packaging.sh
```
