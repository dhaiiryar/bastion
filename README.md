# Bastion

[![CI](https://github.com/dhaiiryar/bastion/actions/workflows/ci.yml/badge.svg)](https://github.com/dhaiiryar/bastion/actions/workflows/ci.yml)
[![License: GPL-3.0-only](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](LICENSE)

A relentless website and app blocker for Linux, macOS, and Windows written in Rust.

> **Beta:** v0.2.1 is currently a beta release.
> Prebuilt release assets include Linux binaries (`x86_64`, `aarch64`), desktop and Firefox for Android browser extensions, and Android verification APKs and AAB (unsigned until signing secrets are configured).
> Linux is the primary verified platform.
> macOS and Windows backends are included in the source tree, but they have not been verified on hardware yet.

## Workspace layout

- `crates/core`: Pure domain model, rule matching, weekly schedules, locks, and change policy (no I/O).
- `crates/ipc`: Versioned newline-delimited JSON protocol and async Unix-socket and Windows named-pipe helpers.
- `crates/platform`: OS-agnostic platform enforcement traits and status types.
- `crates/platform-common`: Shared OS-agnostic enforcement building blocks (DNS forwarder, hosts blocker, DoH IPs, SHA-256 cache).
- `crates/platform-linux`: Linux enforcement backends for web blocking, app blocking, browser policy, tamper/clock guards, session locking, and active window tracking.
- `crates/platform-macos`: macOS website and application blocking enforcers.
- `crates/platform-windows`: Windows website and application blocking enforcers.
- `crates/daemon`: `bastiond`, the state-owning daemon with SQLite persistence and `SO_PEERCRED` peer logging.
- `crates/cli`: `bastionctl`, the command-line client for `bastiond`.
- `crates/nmh`: `bastion-nmh`, the native messaging host bridge for `bastiond`.
- `crates/gui`: `bastion-gui`, desktop GUI and system tray client built with `iced` and `ksni`.
- `crates/pam`: `pam_bastion.so`, Linux PAM account-management module enforcing Bastion Lockdown login restrictions.
- `crates/mobile-ffi`: UniFFI bridge exposing `bastion-core` logic, DNS/DoT/DoH filtering, and userspace IPv4/IPv6 TUN relay for Android.
- `android/`: Android app (Kotlin, Jetpack Compose, Material 3, Room, API 36) with local `VpnService` DNS sinkhole, `UsageStatsManager` app blocking, and opt-in `AccessibilityService` (`isAccessibilityTool="false"`) instant app and browser URL blocking.
- `extension/`: Browser extension for Chrome and Firefox (TypeScript, esbuild, Vitest).
- `packaging/systemd/bastiond.service`: Systemd unit template with `Restart=always` and `RefuseManualStop=yes`.
- `packaging/macos/`: macOS LaunchDaemon plist, entitlements template, and `install-macos.sh` installer.
- `packaging/windows/`: Windows PowerShell scheduled-task installer (`install-windows.ps1`).

## Build and test

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

On macOS and Windows, exclude the Linux-only `bastion-pam` and `bastion-platform-linux` crates:

```bash
cargo clippy --workspace --exclude bastion-pam --exclude bastion-platform-linux --all-targets -- -D warnings
cargo test --workspace --exclude bastion-pam --exclude bastion-platform-linux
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

## Browser extension

Regular host and DNS website blocking works without the browser extension.
Path and keyword web rules, and the browser heartbeat, require the Bastion browser extension (`extension/`, built with `cd extension && pnpm install --frozen-lockfile && pnpm run build`).

When a website block is active and a browser has not connected the extension, `bastion-gui` shows a browser-specific install prompt with a countdown, steps and the installed path, and `bastionctl status` lists the prompt state and remaining time.
A browser that has never connected gets a 5-minute first-install window (`--extension-install-grace-secs` / `BASTIOND_EXTENSION_INSTALL_GRACE_SECS`, default `300` seconds).
A previously connected browser whose heartbeat stops gets a 60-second re-enable window (`--heartbeat-grace-secs` / `BASTIOND_HEARTBEAT_GRACE_SECS`, default `60` seconds).
A browser launched during an active block waits up to `--heartbeat-timeout-secs` (default `15` seconds) for a heartbeat before its window starts.
Deadlines are persisted across daemon and browser restarts and are not reset by polls or dismissing the dialog; once a window ends, `bastiond` closes the browser and relaunching grants only the 15-second startup wait.
Dismissing the dialog hides it for that episode only, and Settings -> Browser extension can turn the dialog off while keeping the warning banner and timer active.
Each browser profile's heartbeat is tracked separately, but enforcement stays per browser process: a profile that does not run the extension cannot be detected while another profile of the same browser is still heartbeating.

Installed extension paths are:

- Linux packages: `/usr/share/bastion/extension/chrome` (unpacked) and `/usr/share/bastion/extension/firefox/manifest.json`
- macOS installer: `/Library/Application Support/Bastion/extension/chrome` and `/Library/Application Support/Bastion/extension/firefox/manifest.json`
- Windows installer: `%ProgramData%\Bastion\extension\chrome` and `%ProgramData%\Bastion\extension\firefox\manifest.json`

Chrome, Chromium, Brave, Edge, and Vivaldi load the `chrome` folder unpacked from their extensions page with Developer mode on.
Firefox loads `firefox/manifest.json` as a temporary add-on from `about:debugging#/runtime/this-firefox`; local builds are unsigned and cleared when Firefox restarts.

You can also download the packaged extensions directly from GitHub Releases:

- **Chrome / Chromium / Brave / Edge / Vivaldi**: Download `bastion-extension-chrome-v0.2.1.zip`, unzip it, open `chrome://extensions`, enable Developer mode, and click **Load unpacked** to select the unzipped folder.
- **Firefox (desktop)**: Download `bastion-extension-firefox-v0.2.1.xpi`, open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on**, and select the `.xpi` file.
  It remains temporary until Mozilla Add-ons (AMO) signing is complete and clears when Firefox restarts.
- **Firefox for Android**: `bastion-extension-firefox-android-v0.2.1.xpi` is unsigned and works only on Firefox Nightly or Beta debug builds until AMO signing is complete.

For Firefox for Android (which does not support desktop `nativeMessaging`), Bastion provides an opt-in loopback-only (`127.0.0.1`) companion bridge and a `firefox-android` extension target (`extension/dist/firefox-android/`).
See [docs/firefox-android-amo.md](docs/firefox-android-amo.md) for the security model, pairing flow, Private Browsing notices, and AMO packaging/custom-collection setup.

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
  --certificate-identity "https://github.com/dhaiiryar/bastion/.github/workflows/release.yml@refs/tags/v0.2.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

### Uninstalling

For built-in lockout protections and manual recovery steps across Linux, macOS, and Windows, see [docs/safety-net-and-recovery.md](docs/safety-net-and-recovery.md).

Package removal hooks (`prerm`, RPM `%preun`, Arch `pre_remove`, and `install.sh --uninstall`) run `bastiond --check-locks` and refuse removal while any Bastion lock is active.
Once all locks have expired or been unlocked, uninstall using the installer script or your system package manager:

```bash
curl -fsSL https://raw.githubusercontent.com/dhaiiryar/bastion/main/packaging/install.sh | sh -s -- --uninstall
```

You can also remove the package directly with `sudo apt remove bastion`, `sudo dnf remove bastion`, `sudo zypper remove bastion`, or `sudo pacman -R bastion`.

### macOS

Build the release binaries and install them along with the `com.bastion.daemon` LaunchDaemon:

```bash
cargo build --release --locked --workspace --exclude bastion-pam --exclude bastion-platform-linux
sudo ./packaging/macos/install-macos.sh
```

`packaging/macos/entitlements.plist` documents the Endpoint Security and Network Extension entitlements required for signed and notarized distribution.
To uninstall once all locks are clear, run:

```bash
sudo ./packaging/macos/install-macos.sh --uninstall
```

### Windows

Build the release binaries and run the installer from an elevated PowerShell prompt:

```powershell
cargo build --release --locked --workspace --exclude bastion-pam --exclude bastion-platform-linux
.\packaging\windows\install-windows.ps1
```

The script installs binaries to `$env:ProgramFiles\Bastion`, prepares `$env:ProgramData\Bastion`, and registers and starts the `bastiond` SYSTEM scheduled task.
To uninstall once all locks are clear, run:

```powershell
.\packaging\windows\install-windows.ps1 -Uninstall
```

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

## Android releases

For Android build reproducibility pins (`rust-toolchain.toml`, `ndkVersion`, `dependenciesInfo`, `--remap-path-prefix`, and 16 KB ELF alignment checks), GitHub Actions signing secrets, Google Play Upload Key enrollment, and the direct-APK rollout checklist, see [docs/android-release.md](docs/android-release.md).
For F-Droid metadata, the draft `fdroiddata` recipe, the GPL-3.0-only dependency audit, and `adi-registration.properties` setup, see [docs/android-fdroid.md](docs/android-fdroid.md).

## Contributing & Community

Contributions are welcome!
Please see [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, build/test commands, and pull request guidelines.
All participants are expected to follow our [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
To report a security vulnerability, please follow [SECURITY.md](SECURITY.md).
See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

Bastion is licensed under the GNU General Public License v3.0 only (`GPL-3.0-only`).
See [LICENSE](LICENSE) for the full license text.
