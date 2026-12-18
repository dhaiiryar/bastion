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
