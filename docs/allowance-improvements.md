# Allowance Improvements Roadmap

This document outlines a phased implementation roadmap for improving Bastion's daily allowance tracking, enforcement, and user feedback.
It compares Bastion's current behavior against Cold Turkey Blocker and defines four prioritized phases of work across the browser extension, daemon, Linux platform layer, core policy engine, CLI, and GUI.

## Overview & Context

Bastion already provides a strong foundation for allowance-based blocking.
Its server-side SQLite persistence survives restarts, its lock-aware policy engine prevents weakening active blocks, its URL matcher supports full-URL path rules, and its `/proc` fallback keeps app allowances working on Wayland compositors where active-window inspection is restricted.

However, several gaps remain in how usage time is accumulated, paused, and communicated to the user.
The table below compares Bastion's current implementation with Cold Turkey Blocker across key allowance behaviors.

| Behavior | Bastion (Current) | Cold Turkey Blocker |
| --- | --- | --- |
| Minimized / unfocused browser | Only counts the active, focused tab | Configurable; can count background tabs or foreground only |
| Minimized / background desktop apps | Uses active-window tracking when available; falls back to `run_proc_allowance_fallback` in `crates/daemon/src/main.rs` on stock Ubuntu GNOME Wayland due to `org.gnome.Shell.Eval` restrictions | Tracks active foreground window; optionally counts background apps |
| Idle / AFK detection | No idle detection; focused tabs and apps continue draining allowance while AFK | Pauses allowance after 3 minutes (180 seconds) of user inactivity |
| Screen locked / sleep | `/proc` fallback continues draining while locked; `takePendingUsageChunk` in `extension/src/background.ts` caps jumps only at `MAX_USAGE_CHUNK_SECS` | Immediately pauses allowance when the screen is locked or the system sleeps |
| Video / audio playback exception | No idle/audio distinction | Continues counting allowance during active video/audio playback even without mouse or keyboard input |
| Allowance refill windows | `DailyAllowance { daily_limit_secs }` resetting at local midnight | Supports daily, weekly, rolling, and session-based refill windows |
| In-use feedback / warnings | No badge countdown or pre-exhaustion warnings; `extension/src/popup.ts` does not show live remaining allowance | Displays remaining time and warns before allowance expires |

### Phase Summary

| Phase | Priority | Scope | Key Components |
| --- | --- | --- | --- |
| Phase 1: Idle & Screen-Lock Pausing | High | Pause web and app usage on AFK, lock screen, and suspend/wake | `extension/build.mjs`, `extension/src/background.ts`, `crates/platform-linux/src/session_locker.rs`, `crates/platform-linux/src/window_tracker.rs`, `crates/daemon/src/main.rs`, `crates/gui/src/app.rs` |
| Phase 2: Video / Audible Exception & Background Strictness Toggle | High | Preserve counting for audible media while idle; add opt-in `count_background` toggle | `extension/src/background.ts`, `crates/core/src/stats.rs`, `crates/core/src/block.rs`, `crates/core/src/policy.rs`, `crates/ipc/src/protocol.rs`, `crates/daemon/src/state.rs`, `crates/daemon/src/store.rs`, `crates/cli/src/main.rs`, `crates/gui/src/app.rs` |
| Phase 3: Live Remaining-Time Badge & Pre-Exhaustion Warnings | Medium | Surface remaining allowance in extension badge/popup and desktop notifications | `crates/ipc/src/protocol.rs`, `crates/nmh/src/main.rs`, `extension/src/types.ts`, `extension/src/native.ts`, `extension/src/background.ts`, `extension/src/popup.ts`, `extension/public/popup.html`, `crates/gui/src/app.rs` |
| Phase 4: Flexible Allowance Refill Windows | Lower | Generalize `DailyAllowance` to daily, weekly, rolling, and per-session windows | `crates/core/src/stats.rs`, `crates/core/src/block.rs`, `crates/core/src/policy.rs`, `crates/daemon/src/store.rs`, `crates/daemon/src/state.rs`, `crates/ipc/src/protocol.rs`, `crates/cli/src/main.rs`, `crates/gui/src/app.rs` |

---

## Phase 1 — Idle & Screen-Lock Pausing (High Priority)

### Goal & Problem Statement

Users lose allowance time when they walk away from a focused tab or application without locking their screen.
On Ubuntu GNOME Wayland, `run_proc_allowance_fallback` in `crates/daemon/src/main.rs` also continues draining app allowances while the session is locked because matching processes remain alive in `/proc`.
Additionally, when a laptop suspends and wakes, `takePendingUsageChunk` in `extension/src/background.ts` computes elapsed wall-clock time and caps it only at `MAX_USAGE_CHUNK_SECS`, which can falsely deduct a full chunk of allowance across sleep.

### Browser Extension Changes

- Add the `"idle"` permission to both the Chrome and Firefox manifests in `extension/build.mjs`.
- Register a `chrome.idle.onStateChanged` listener in `extension/src/background.ts` with a detection interval of `180` seconds to match Cold Turkey's 3-minute rule.
- When the idle state transitions to `"idle"` or `"locked"`, flush any pending usage chunk up to that transition and pause further usage accumulation.
- When the idle state transitions back to `"active"`, reset the usage anchor timestamp and resume tracking.
- Add a suspend/wake jump guard in `takePendingUsageChunk` in `extension/src/background.ts` so wall-clock jumps significantly larger than the expected heartbeat cadence are capped or discarded instead of draining allowance.

### Daemon & Linux Platform Changes

- Query the `logind` session lock state (`org.freedesktop.login1.Session` `LockedHint` property over D-Bus) in `crates/platform-linux` near `crates/platform-linux/src/session_locker.rs` and `crates/platform-linux/src/window_tracker.rs`.
- Gate both the daemon active-window usage loop and `run_proc_allowance_fallback` in `crates/daemon/src/main.rs` on the session being unlocked so locking the screen immediately pauses allowance consumption.
- Optionally check desktop idle time in `crates/gui/src/app.rs` before calling `report_window_usage` using `org.gnome.Mutter.IdleMonitor`, `ext-idle-notify-v1`, or X11 `XScreenSaverQueryInfo` depending on the active session.

### Acceptance Criteria & Test Plan

- **Extension unit/manual tests**: Verify `"idle"` is present in built Chrome and Firefox manifests from `extension/build.mjs`, and verify `takePendingUsageChunk` discards or caps simulated suspend/wake jumps.
- **Extension state transitions**: Confirm `chrome.idle.onStateChanged` flushes pending usage on `"idle"` and `"locked"` and resumes cleanly on `"active"`.
- **Daemon & platform tests**: Unit-test the lock-state gate in `crates/daemon/src/main.rs` with a mocked session lock provider so locked sessions record zero usage in both active-window and `/proc` fallback modes.
- **Manual verification on Ubuntu**: Lock the GNOME Wayland session while a tracked app is open, wait 60 seconds, unlock, and confirm no allowance was deducted.

---

## Phase 2 — Video / Audible Exception & Background Strictness Toggle (High Priority)

### Goal & Problem Statement

Pausing allowance after 3 minutes of input inactivity breaks legitimate use cases such as watching a lecture or video on an allowance-limited site.
Conversely, under default foreground-only tracking, a user can play YouTube on a second monitor while another window is focused and bypass the allowance entirely.
On GNOME Wayland, Bastion also silently falls back to `/proc` process counting without surfacing that strictness mode to the user.

### Video / Audible Exception

- In `extension/src/background.ts`, when `chrome.idle.onStateChanged` transitions to `"idle"` (but **not** `"locked"`), inspect the active tracked tab for `tab.audible === true` (or active video playback).
- If the tracked tab is audible, keep accumulating allowance time while the session remains unlocked.
- Once audio stops or the screen transitions to `"locked"`, pause allowance accumulation immediately.

### Configurable Strictness Toggle (`count_background`)

- Add an opt-in `count_background: bool` field (defaulting to `false` when active-window tracking is available) to allowance configuration in `crates/core/src/stats.rs` and `crates/core/src/block.rs`.
- Update lock-aware policy validation in `crates/core/src/policy.rs`: enabling `count_background` is a tightening change and is allowed on locked blocks, whereas disabling `count_background` on a locked block is a weakening change and must be rejected.
- Wire `count_background` through `crates/ipc/src/protocol.rs`, `crates/daemon/src/state.rs`, `crates/daemon/src/store.rs`, `crates/cli/src/main.rs`, and `crates/gui/src/app.rs`.
- **Web behavior**: When `count_background` is enabled, `extension/src/background.ts` counts open matching tabs even when they are inactive or unfocused, closing the second-monitor loophole.
- **Desktop app behavior**: Make foreground-only vs. `/proc` process counting explicit, and display a visible status notice in `crates/gui/src/app.rs` and CLI status output when GNOME Wayland forces `/proc` fallback mode.

### Acceptance Criteria & Test Plan

- **Core policy tests**: Add unit tests in `crates/core/src/policy.rs` verifying that enabling `count_background` on a locked block succeeds and disabling it fails.
- **Storage & IPC tests**: Verify `crates/daemon/src/store.rs` migrates existing blocks with `count_background = false` and round-trips the flag over `crates/ipc/src/protocol.rs`.
- **Extension behavior**: Confirm an audible tab continues draining allowance during `"idle"` but stops on `"locked"`, and confirm unfocused matching tabs drain allowance when `count_background` is `true`.

---

## Phase 3 — Live Remaining-Time Badge & Pre-Exhaustion Warnings (Medium Priority)

### Goal & Problem Statement

Users currently receive no in-browser countdown or advance warning before an allowance expires, resulting in abrupt tab redirects or app terminations.
Surfacing remaining time in the extension badge, popup, and desktop notifications gives users clear feedback to wrap up their work.

### Browser Extension UX

- Extend `crates/ipc/src/protocol.rs` and `crates/nmh/src/main.rs` so `checkUrl` or usage-heartbeat acknowledgments return the remaining allowance seconds for the active tab.
- Update `extension/src/types.ts` and `extension/src/native.ts` to parse and carry the remaining allowance metadata.
- In `extension/src/background.ts`, render a compact badge text (for example, `12m` or `<1m`) with a yellow tint/icon state whenever the active tab matches an allowance-limited rule.
- Update `extension/src/popup.ts` and `extension/public/popup.html` to list active allowances and their live remaining time.

### Desktop Notifications

- In `crates/gui/src/app.rs`, emit desktop notifications at pre-exhaustion thresholds (such as 5 minutes and 1 minute remaining, or configurable thresholds) before enforcement redirects tabs or terminates apps.
- Deduplicate notifications per block, per threshold, and per allowance period so users are not spammed on every poll tick.

### Acceptance Criteria & Test Plan

- **Protocol & NMH tests**: Verify `crates/ipc/src/protocol.rs` and `crates/nmh/src/main.rs` serialize and forward remaining allowance seconds without breaking older clients.
- **Extension UI**: Confirm the badge displays remaining minutes on allowance-limited sites, clears on non-limited sites, and appears in `extension/public/popup.html`.
- **Desktop notifications**: Unit-test the threshold deduplication logic in `crates/gui/src/app.rs` to ensure each warning fires at most once per period.

---

## Phase 4 — Flexible Allowance Refill Windows (Lower Priority)

### Goal & Problem Statement

Bastion currently models allowances solely as `DailyAllowance { daily_limit_secs }` resetting at local midnight.
Users who want weekly budgets, rolling time windows, or per-session limits cannot express those schedules.

### Core & Storage Design

- Introduce a refill period enum in `crates/core/src/stats.rs` and `crates/core/src/block.rs` supporting `Daily`, `Weekly`, `RollingWindow`, and `PerBlockSession`.
- Design a backward-compatible SQLite migration in `crates/daemon/src/store.rs` that preserves all existing `DailyAllowance` rows by defaulting their refill period to `Daily`.
- Define lock-aware tightening and weakening rules in `crates/core/src/policy.rs`: shortening the time budget or lengthening the refill window is tightening (allowed while locked), whereas extending the budget or shortening the refill window is weakening (rejected while locked).
- Update `crates/daemon/src/state.rs`, `crates/ipc/src/protocol.rs`, `crates/cli/src/main.rs`, and `crates/gui/src/app.rs` to configure, persist, and display the selected refill period and limit.

### Acceptance Criteria & Test Plan

- **Migration tests**: Verify `crates/daemon/src/store.rs` cleanly migrates existing databases with `DailyAllowance` rows and preserves accumulated usage.
- **Policy tests**: Test all refill-period transitions in `crates/core/src/policy.rs` to confirm weakening edits are rejected on locked blocks.
- **CLI & GUI**: Verify creating and inspecting `Daily`, `Weekly`, `RollingWindow`, and `PerBlockSession` allowances works end-to-end.

---

## Cross-Cutting Constraints & Phase Sequencing

### Backward Compatibility

- Keep `crates/ipc/src/protocol.rs` additive with `#[serde(default)]` fields so older extension or CLI builds do not fail to deserialize daemon responses.
- Ensure `crates/daemon/src/store.rs` runs idempotent SQLite migrations that preserve existing allowance usage and block definitions.
- Maintain existing `crates/cli/src/main.rs` flags and defaults so existing scripts continue working unchanged.

### Lock-Guard Non-Weakening Invariants

- Every new allowance knob (`count_background`, refill windows, or thresholds) must be evaluated by `crates/core/src/policy.rs` against active lock state.
- Any change that grants more allowance time or reduces enforcement strictness while a block is locked must be rejected.

### Cross-Platform Compilation & Fallbacks

- Gate Linux-specific D-Bus, `logind`, Wayland, and X11 idle/lock queries behind `#[cfg(target_os = "linux")]` so `macos` and `windows` builds continue compiling cleanly.
- Treat unavailable D-Bus or Wayland idle APIs as graceful fallbacks rather than fatal errors, and surface degraded tracking modes clearly in the UI.

### Recommended Execution Order

1. **Phase 1 (Idle & Screen-Lock Pausing)**: Establishes accurate active-time measurement and prevents false drain during AFK, lock screen, and sleep.
2. **Phase 2 (Video / Audible Exception & Background Strictness Toggle)**: Builds directly on Phase 1's idle state machine to distinguish passive media playback from true AFK and closes background loopholes.
3. **Phase 3 (Live Remaining-Time Badge & Pre-Exhaustion Warnings)**: Surfaces the now-accurate remaining allowance to users in real time.
4. **Phase 4 (Flexible Allowance Refill Windows)**: Generalizes the underlying budget and reset model once tracking, strictness, and UX feedback are solid.
