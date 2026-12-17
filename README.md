# blocker-app

A Cold Turkey-style distraction blocker for Linux written in Rust.
The project name and licence are not yet finalised, so working names `blockerd`, `blockerctl`, and the `blocker-` crate prefix are used throughout.

## Workspace layout

- `crates/core`: Pure domain model, rule matching, weekly schedules, locks, and change policy (no I/O).
- `crates/ipc`: Versioned newline-delimited JSON protocol and async Unix-socket helpers.
- `crates/daemon`: `blockerd`, the state-owning daemon with SQLite persistence and `SO_PEERCRED` peer logging.
- `crates/cli`: `blockerctl`, the command-line client for `blockerd`.
- `packaging/systemd/blockerd.service`: Systemd unit template with `Restart=always` and `RefuseManualStop=yes`.

## Build and test

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Running in development mode

When started as an unprivileged user, `blockerd` defaults to `$XDG_RUNTIME_DIR/blockerd.sock` and `$XDG_DATA_HOME/blockerd/state.db`.
You can also override both paths with `--socket` and `--db` (or `BLOCKERD_SOCKET` and `BLOCKERD_DB`).

Start the daemon in one terminal:

```bash
cargo run --bin blockerd -- --socket /tmp/blockerd-dev.sock --db /tmp/blockerd-dev.db
```

Drive it with `blockerctl` from another terminal:

```bash
export BLOCKERD_SOCKET=/tmp/blockerd-dev.sock

cargo run --bin blockerctl -- status
cargo run --bin blockerctl -- block add social --web reddit.com --web "*.x.com" --web youtube.com/shorts
cargo run --bin blockerctl -- block list
cargo run --bin blockerctl -- lock timer social 1h
cargo run --bin blockerctl -- block disable social   # rejected while locked
cargo run --bin blockerctl -- status --json
```
