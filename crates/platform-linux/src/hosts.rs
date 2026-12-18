//! `/etc/hosts` fallback website blocker (re-exported from `bastion-platform-common`).

pub use bastion_platform_common::hosts::{BEGIN_MARKER, DEFAULT_HOSTS_PATH, END_MARKER, HostsWebBlocker, render_hosts};

/// Creates a [`HostsWebBlocker`] for `path` that clears Linux `+i` immutable attributes before writes.
pub fn linux_hosts_blocker(path: impl Into<std::path::PathBuf>) -> HostsWebBlocker {
    HostsWebBlocker::new(path).with_pre_write(|p| {
        crate::immutable::set_immutable_best_effort(p, false);
    })
}
