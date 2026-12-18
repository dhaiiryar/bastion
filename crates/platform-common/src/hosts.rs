//! System hosts file fallback website blocker.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use bastion_core::PolicySnapshot;
use bastion_platform::{PlatformError, WebBlocker, WebEnforcerKind, WebEnforcerStatus};

/// Default system hosts file path on Unix.
#[cfg(unix)]
pub const DEFAULT_HOSTS_PATH: &str = "/etc/hosts";
/// Default system hosts file path on Windows.
#[cfg(windows)]
pub const DEFAULT_HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";

/// Opening marker for the `bastion` managed section in a hosts file.
pub const BEGIN_MARKER: &str = "# BEGIN bastion managed block (do not edit)";
/// Closing marker for the `bastion` managed section in a hosts file.
pub const END_MARKER: &str = "# END bastion managed block";

/// Renders a hosts file with the `bastion` managed block replaced or removed.
///
/// Any existing section from [`BEGIN_MARKER`] through [`END_MARKER`] (or to EOF if an
/// unclosed [`BEGIN_MARKER`] is encountered) is stripped while preserving unrelated lines.
pub fn render_hosts(existing: &str, domains: &[String]) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        if !in_block {
            if line == BEGIN_MARKER {
                in_block = true;
            } else {
                kept.push(line);
            }
        } else if line == END_MARKER {
            in_block = false;
        }
    }

    // Drop trailing blank lines so repeated updates do not accumulate whitespace at EOF.
    while kept.last().is_some_and(|line| line.trim().is_empty()) {
        kept.pop();
    }

    let mut out = String::new();
    if !kept.is_empty() {
        out.push_str(&kept.join("\n"));
        out.push('\n');
    }

    if !domains.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(BEGIN_MARKER);
        out.push('\n');
        for domain in domains {
            let _ = writeln!(out, "0.0.0.0 {domain}");
        }
        out.push_str(END_MARKER);
        out.push('\n');
    }

    out
}

#[derive(Debug, Default)]
struct HostsState {
    last_policy: Option<PolicySnapshot>,
    active: bool,
}

/// [`WebBlocker`] implementation that writes blocked exact domains to a hosts file.
#[derive(Debug)]
pub struct HostsWebBlocker {
    path: PathBuf,
    pre_write: Option<fn(&Path)>,
    state: Mutex<HostsState>,
}

impl HostsWebBlocker {
    /// Creates a hosts blocker targeting `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), pre_write: None, state: Mutex::new(HostsState::default()) }
    }

    /// Creates a hosts blocker targeting [`DEFAULT_HOSTS_PATH`].
    pub fn system() -> Self {
        Self::new(DEFAULT_HOSTS_PATH)
    }

    /// Registers a platform hook invoked before replacing the target hosts file.
    #[must_use]
    pub fn with_pre_write(mut self, hook: fn(&Path)) -> Self {
        self.pre_write = Some(hook);
        self
    }
}

impl WebBlocker for HostsWebBlocker {
    fn apply(&self, policy: &PolicySnapshot) -> Result<(), PlatformError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.last_policy.as_ref() == Some(policy) {
            return Ok(());
        }

        if policy.has_dns_only_web_rules() {
            tracing::warn!(
                "active policy contains wildcard, keyword, or allowlist rules that require DNS firewall mode and are ignored by hosts fallback"
            );
        }

        let (existing, existed) = match std::fs::read_to_string(&self.path) {
            Ok(contents) => (contents, true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (String::new(), false),
            Err(err) => return Err(PlatformError::Io(err)),
        };

        let domains = policy.hosts_fallback_domains();
        let rendered = render_hosts(&existing, &domains);

        if rendered != existing || (!existed && !domains.is_empty()) {
            write_hosts_atomically(&self.path, &rendered, self.pre_write)?;
        }

        state.last_policy = Some(policy.clone());
        state.active = !domains.is_empty();
        Ok(())
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match std::fs::read_to_string(&self.path) {
            Ok(existing) => {
                let cleaned = render_hosts(&existing, &[]);
                if cleaned != existing {
                    write_hosts_atomically(&self.path, &cleaned, self.pre_write)?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(PlatformError::Io(err)),
        }

        state.last_policy = None;
        state.active = false;
        Ok(())
    }

    fn status(&self) -> WebEnforcerStatus {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        WebEnforcerStatus {
            kind: WebEnforcerKind::HostsFallback,
            active: state.active,
            dns_listen_addr: None,
            detail: Some(self.path.display().to_string()),
        }
    }

    fn repair(&self, policy: &PolicySnapshot) -> Result<bool, PlatformError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let domains = policy.hosts_fallback_domains();
        if domains.is_empty() {
            return Ok(false);
        }

        let (existing, existed) = match std::fs::read_to_string(&self.path) {
            Ok(contents) => (contents, true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (String::new(), false),
            Err(err) => return Err(PlatformError::Io(err)),
        };

        let rendered = render_hosts(&existing, &domains);
        if rendered != existing || !existed {
            write_hosts_atomically(&self.path, &rendered, self.pre_write)?;
            state.last_policy = Some(policy.clone());
            state.active = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn managed_paths(&self) -> Vec<PathBuf> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active { vec![self.path.clone()] } else { Vec::new() }
    }

    fn shutdown_preserving_files(&self) -> Result<(), PlatformError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.last_policy = None;
        state.active = false;
        Ok(())
    }
}

fn write_hosts_atomically(path: &Path, contents: &str, pre_write: Option<fn(&Path)>) -> Result<(), PlatformError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));

    let existing_perms = std::fs::metadata(path).ok().map(|meta| meta.permissions());

    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(contents.as_bytes())?;
    temp.flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = existing_perms.unwrap_or_else(|| std::fs::Permissions::from_mode(0o644));
        temp.as_file().set_permissions(perms)?;
    }
    #[cfg(not(unix))]
    if let Some(perms) = existing_perms {
        temp.as_file().set_permissions(perms)?;
    }

    if let Some(hook) = pre_write {
        hook(path);
    }

    match temp.persist(path) {
        Ok(_) => Ok(()),
        Err(err) if is_rename_fallback_error(&err.error) => {
            // Bind-mounted /etc/hosts (e.g., containers) rejects rename(2) with EXDEV or EBUSY.
            drop(err);
            std::fs::write(path, contents.as_bytes()).map_err(PlatformError::Io)
        }
        Err(err) => Err(PlatformError::Io(err.error)),
    }
}

fn is_rename_fallback_error(err: &std::io::Error) -> bool {
    let kind_match = matches!(err.kind(), std::io::ErrorKind::CrossesDevices | std::io::ErrorKind::ResourceBusy);
    #[cfg(unix)]
    let raw_match = matches!(err.raw_os_error(), Some(18 | 16));
    #[cfg(not(unix))]
    let raw_match = false;
    kind_match || raw_match
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use bastion_core::{Block, BlockSettings, Mode};
    use jiff::civil::date;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;

    fn snapshot(rules: &[&str], mode: Mode) -> PolicySnapshot {
        let mut settings = BlockSettings::new("test");
        settings.mode = mode;
        settings.web_rules = rules.iter().map(|r| r.parse().expect("valid rule")).collect();
        let block = Block::new(Uuid::from_u128(1), settings);
        let at = date(2026, 12, 14).at(12, 0, 0, 0);
        PolicySnapshot::from_blocks(&[block], at)
    }

    #[test]
    fn render_hosts_adds_replaces_and_removes_block() {
        let base = "127.0.0.1 localhost\n::1 localhost\n";
        let domains = vec!["reddit.com".to_owned(), "www.reddit.com".to_owned()];

        let added = render_hosts(base, &domains);
        assert_eq!(
            added,
            format!(
                "127.0.0.1 localhost\n::1 localhost\n\n{BEGIN_MARKER}\n0.0.0.0 reddit.com\n0.0.0.0 www.reddit.com\n{END_MARKER}\n"
            )
        );

        let idempotent = render_hosts(&added, &domains);
        assert_eq!(idempotent, added);

        let updated = render_hosts(&added, &["news.com".to_owned()]);
        assert_eq!(
            updated,
            format!("127.0.0.1 localhost\n::1 localhost\n\n{BEGIN_MARKER}\n0.0.0.0 news.com\n{END_MARKER}\n")
        );

        let removed = render_hosts(&updated, &[]);
        assert_eq!(removed, base);
    }

    #[test]
    fn render_hosts_handles_empty_existing_and_no_trailing_newline() {
        let added_empty = render_hosts("", &["example.com".to_owned()]);
        assert_eq!(added_empty, format!("{BEGIN_MARKER}\n0.0.0.0 example.com\n{END_MARKER}\n"));
        assert_eq!(render_hosts(&added_empty, &[]), "");

        let no_nl = "127.0.0.1 localhost";
        let with_block = render_hosts(no_nl, &["example.com".to_owned()]);
        assert_eq!(with_block, format!("127.0.0.1 localhost\n\n{BEGIN_MARKER}\n0.0.0.0 example.com\n{END_MARKER}\n"));
        assert_eq!(render_hosts(no_nl, &[]), "127.0.0.1 localhost\n");
    }

    #[test]
    fn render_hosts_preserves_trailing_content_and_strips_unclosed_begin_marker() {
        let existing =
            format!("127.0.0.1 localhost\n\n{BEGIN_MARKER}\n0.0.0.0 old.com\n{END_MARKER}\n127.0.1.1 myhost\n");
        let cleaned = render_hosts(&existing, &[]);
        assert_eq!(cleaned, "127.0.0.1 localhost\n\n127.0.1.1 myhost\n");

        let unclosed = format!("127.0.0.1 localhost\n\n{BEGIN_MARKER}\n0.0.0.0 orphan.com\n0.0.0.0 more.com\n");
        assert_eq!(render_hosts(&unclosed, &[]), "127.0.0.1 localhost\n");
        assert_eq!(
            render_hosts(&unclosed, &["fresh.com".to_owned()]),
            format!("127.0.0.1 localhost\n\n{BEGIN_MARKER}\n0.0.0.0 fresh.com\n{END_MARKER}\n")
        );
    }

    #[test]
    fn hosts_blocker_apply_idempotent_update_and_shutdown() {
        let dir = TempDir::new().expect("create temp dir");
        let hosts_path = dir.path().join("hosts");
        let initial = "127.0.0.1 localhost\n";
        std::fs::write(&hosts_path, initial).expect("seed hosts");

        let blocker = HostsWebBlocker::new(&hosts_path);
        assert_eq!(
            blocker.status(),
            WebEnforcerStatus {
                kind: WebEnforcerKind::HostsFallback,
                active: false,
                dns_listen_addr: None,
                detail: Some(hosts_path.display().to_string()),
            }
        );

        let policy_a = snapshot(&["reddit.com", "*.youtube.com"], Mode::Blocklist);
        blocker.apply(&policy_a).expect("apply policy A");
        assert!(blocker.status().active);
        let after_a = std::fs::read_to_string(&hosts_path).expect("read after A");
        assert!(after_a.contains("0.0.0.0 reddit.com\n"));
        assert!(after_a.contains("0.0.0.0 www.reddit.com\n"));
        assert!(!after_a.contains("youtube.com"));

        // Corrupt the file externally to verify idempotent re-apply skips disk work when policy matches.
        std::fs::write(&hosts_path, "sentinel\n").expect("write sentinel");
        blocker.apply(&policy_a).expect("idempotent re-apply");
        assert_eq!(std::fs::read_to_string(&hosts_path).expect("read sentinel"), "sentinel\n");

        // Applying a changed policy updates the file cleanly.
        let policy_b = snapshot(&["news.com"], Mode::Blocklist);
        blocker.apply(&policy_b).expect("apply policy B");
        let after_b = std::fs::read_to_string(&hosts_path).expect("read after B");
        assert_eq!(
            after_b,
            format!("sentinel\n\n{BEGIN_MARKER}\n0.0.0.0 news.com\n0.0.0.0 www.news.com\n{END_MARKER}\n")
        );

        // Shutdown strips the managed block and marks inactive.
        blocker.shutdown().expect("shutdown");
        assert!(!blocker.status().active);
        assert_eq!(std::fs::read_to_string(&hosts_path).expect("read after shutdown"), "sentinel\n");
    }

    #[test]
    fn hosts_blocker_handles_missing_file_on_empty_policy_and_shutdown() {
        let dir = TempDir::new().expect("create temp dir");
        let hosts_path = dir.path().join("missing-hosts");
        let blocker = HostsWebBlocker::new(&hosts_path);

        blocker.apply(&PolicySnapshot::default()).expect("empty apply");
        assert!(!hosts_path.exists());
        assert!(!blocker.status().active);

        blocker.shutdown().expect("shutdown missing");
        assert!(!hosts_path.exists());

        let policy = snapshot(&["example.com"], Mode::Blocklist);
        blocker.apply(&policy).expect("apply creates file");
        assert!(hosts_path.exists());
        assert!(blocker.status().active);

        blocker.shutdown().expect("shutdown removes block");
        assert!(!blocker.status().active);
        assert_eq!(std::fs::read_to_string(&hosts_path).expect("read cleaned"), "");
    }

    #[test]
    fn hosts_blocker_repair_restores_tampered_and_deleted_files() {
        let dir = TempDir::new().expect("create temp dir");
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("seed hosts");

        let blocker = HostsWebBlocker::new(&hosts_path);
        assert_eq!(blocker.managed_paths(), Vec::<PathBuf>::new());

        let policy = snapshot(&["reddit.com"], Mode::Blocklist);
        blocker.apply(&policy).expect("apply policy");
        assert_eq!(blocker.managed_paths(), vec![hosts_path.clone()]);

        // Untouched file requires no repair.
        assert!(!blocker.repair(&policy).expect("repair untouched"));

        // Tamper with contents.
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("tamper hosts");
        assert!(blocker.repair(&policy).expect("repair tampered"));
        let repaired = std::fs::read_to_string(&hosts_path).expect("read repaired");
        assert!(repaired.contains("0.0.0.0 reddit.com\n"));
        assert!(!blocker.repair(&policy).expect("no second repair"));

        // Delete file completely.
        std::fs::remove_file(&hosts_path).expect("delete hosts");
        assert!(blocker.repair(&policy).expect("repair deleted"));
        assert!(hosts_path.exists());
        assert!(std::fs::read_to_string(&hosts_path).expect("read recreated").contains("0.0.0.0 reddit.com\n"));

        // Empty policy does not trigger repair.
        assert!(!blocker.repair(&PolicySnapshot::default()).expect("empty policy repair"));
    }

    #[test]
    fn hosts_blocker_shutdown_preserving_files_keeps_hosts_intact() {
        let dir = TempDir::new().expect("create temp dir");
        let hosts_path = dir.path().join("hosts");
        let blocker = HostsWebBlocker::new(&hosts_path);
        let policy = snapshot(&["example.com"], Mode::Blocklist);

        blocker.apply(&policy).expect("apply policy");
        let expected = std::fs::read_to_string(&hosts_path).expect("read applied");

        blocker.shutdown_preserving_files().expect("shutdown preserving files");
        assert!(!blocker.status().active);
        assert_eq!(blocker.managed_paths(), Vec::<PathBuf>::new());
        assert_eq!(std::fs::read_to_string(&hosts_path).expect("read preserved"), expected);
    }

    #[test]
    fn hosts_blocker_invokes_pre_write_hook() {
        static CALLED: AtomicBool = AtomicBool::new(false);
        fn hook(_path: &Path) {
            CALLED.store(true, Ordering::Release);
        }

        let dir = TempDir::new().expect("create temp dir");
        let hosts_path = dir.path().join("hosts");
        let blocker = HostsWebBlocker::new(&hosts_path).with_pre_write(hook);
        blocker.apply(&snapshot(&["example.com"], Mode::Blocklist)).expect("apply policy");
        assert!(CALLED.load(Ordering::Acquire));
    }
}
