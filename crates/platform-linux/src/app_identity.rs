//! Process identity inspection, SHA-256 caching, and blocked-process sweeping via `/proc`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use bastion_core::AppIdentity;
use bastion_platform::PlatformError;
use ring::digest::{Context, SHA256};
use rustix::process::{Pid, Signal, kill_process};
use tracing::warn;

use crate::app_policy::CompiledAppPolicy;
use crate::desktop::extract_flatpak_run_app_id;

const MAX_SHA256_CACHE_ENTRIES: usize = 4096;
const HASH_READ_CHUNK_SIZE: usize = 64 * 1024;

type CacheKey = (u64, u64, i64, i64, u64);

/// Owned process identity attributes extracted from `/proc` or `fanotify` metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnedAppIdentity {
    pub exe: Option<PathBuf>,
    pub comm: String,
    pub sha256: Option<String>,
    pub flatpak_id: Option<String>,
    pub snap_name: Option<String>,
    pub appimage_path: Option<PathBuf>,
    pub desktop_id: Option<String>,
}

impl OwnedAppIdentity {
    /// Borrows this owned identity as a [`bastion_core::AppIdentity`].
    pub fn as_identity(&self) -> AppIdentity<'_> {
        AppIdentity {
            exe: self.exe.as_deref(),
            comm: &self.comm,
            sha256: self.sha256.as_deref(),
            flatpak_id: self.flatpak_id.as_deref(),
            snap_name: self.snap_name.as_deref(),
            appimage_path: self.appimage_path.as_deref(),
            desktop_id: self.desktop_id.as_deref(),
        }
    }
}

/// Bounded in-memory SHA-256 cache keyed by `(dev, ino, mtime_sec, mtime_nsec, size)`.
#[derive(Debug, Default)]
pub struct Sha256Cache {
    entries: HashMap<CacheKey, String>,
}

impl Sha256Cache {
    /// Creates an empty [`Sha256Cache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of cached digests.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the cache contains no digests.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the lowercase hex SHA-256 digest for `path`, reading and caching on miss.
    pub fn get_or_hash(&mut self, path: &Path) -> Option<String> {
        let mut file = File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }

        let key: CacheKey = (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.size());
        if let Some(cached) = self.entries.get(&key) {
            return Some(cached.clone());
        }

        let digest = compute_sha256_hex(&mut file)?;
        if self.entries.len() >= MAX_SHA256_CACHE_ENTRIES {
            self.entries.clear();
        }
        self.entries.insert(key, digest.clone());
        Some(digest)
    }
}

fn compute_sha256_hex(file: &mut File) -> Option<String> {
    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; HASH_READ_CHUNK_SIZE];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => ctx.update(&buf[..n]),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Some(hex)
}

/// Inspects process `pid` under `proc_root` to construct an [`OwnedAppIdentity`].
///
/// Returns `None` when neither an executable path nor a non-empty `comm` can be read
/// (for instance, when the process has already exited).
pub fn inspect_process_in(
    proc_root: &Path,
    pid: u32,
    exe_override: Option<PathBuf>,
    hash_file: Option<&Path>,
    hash_cache: Option<&Mutex<Sha256Cache>>,
) -> Option<OwnedAppIdentity> {
    let proc_dir = proc_root.join(pid.to_string());

    let exe = exe_override.map(strip_deleted_suffix_path).or_else(|| read_exe_link(&proc_dir.join("exe")));
    let raw_comm = read_trimmed_file(&proc_dir.join("comm"));

    if exe.is_none() && raw_comm.is_none() {
        return None;
    }

    let comm = raw_comm
        .or_else(|| exe.as_deref().and_then(Path::file_name).and_then(|s| s.to_str()).map(ToOwned::to_owned))?;

    let environ = read_nul_entries(&proc_dir.join("environ"));
    let cmdline = read_nul_entries(&proc_dir.join("cmdline"));
    let cgroup = fs::read_to_string(proc_dir.join("cgroup")).ok();
    let flatpak_info = fs::read_to_string(proc_dir.join("root/.flatpak-info")).ok();

    let flatpak_id = extract_flatpak_id(&environ, flatpak_info.as_deref(), cgroup.as_deref(), &cmdline);
    let snap_name = extract_snap_name(&environ, exe.as_deref(), cgroup.as_deref());
    let appimage_path = extract_appimage_path(&environ, exe.as_deref());
    let desktop_id = extract_desktop_id(&environ, cgroup.as_deref());

    let sha256 = if let Some(cache) = hash_cache
        && let Some(target) = hash_file.or(exe.as_deref())
    {
        cache.lock().unwrap_or_else(PoisonError::into_inner).get_or_hash(target)
    } else {
        None
    };

    Some(OwnedAppIdentity { exe, comm, sha256, flatpak_id, snap_name, appimage_path, desktop_id })
}

/// Strategy for terminating blocked processes.
pub trait ProcessKiller: Send + Sync + std::fmt::Debug {
    /// Terminates process `pid` (using `SIGKILL` when `force` is true).
    fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError>;
}

/// [`ProcessKiller`] implementation sending POSIX signals via `rustix`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SignalProcessKiller;

impl ProcessKiller for SignalProcessKiller {
    fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
        let raw_pid = i32::try_from(pid).map_err(|_| {
            PlatformError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("process id {pid} exceeds i32::MAX"),
            ))
        })?;
        let target_pid = Pid::from_raw(raw_pid).ok_or_else(|| {
            PlatformError::Io(std::io::Error::new(ErrorKind::InvalidInput, format!("invalid process id {pid}")))
        })?;

        let signal = if force { Signal::KILL } else { Signal::TERM };
        match kill_process(target_pid, signal) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(err) => Err(PlatformError::Io(err.into())),
        }
    }
}

/// `PF_KTHREAD` task flag from Linux `<linux/sched.h>`.
const PF_KTHREAD: u64 = 0x0020_0000;

/// Sweeps running processes in `proc_root` and kills any matching `policy`.
///
/// Skips PID 0, PID 1, PID 2 (`kthreadd`), kernel threads, and `self_pid`.
/// Returns the PIDs for which `killer.kill_process` succeeded.
pub fn sweep_blocked_processes_in(
    proc_root: &Path,
    policy: &CompiledAppPolicy,
    self_pid: u32,
    hash_cache: &Mutex<Sha256Cache>,
    killer: &dyn ProcessKiller,
) -> Vec<u32> {
    if !policy.is_active() {
        return Vec::new();
    }

    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };

    let cache_opt = if policy.needs_sha256() { Some(hash_cache) } else { None };
    let mut terminated_pids = Vec::new();

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid <= 2 || pid == self_pid {
            continue;
        }

        let proc_dir = proc_root.join(pid_str);
        if is_kernel_thread(&proc_dir) {
            continue;
        }

        let Some(identity) = inspect_process_in(proc_root, pid, None, None, cache_opt) else {
            continue;
        };

        // Kernel threads and zombies have neither an executable link nor command-line arguments.
        if identity.exe.is_none() && fs::read(proc_dir.join("cmdline")).is_ok_and(|bytes| bytes.is_empty()) {
            continue;
        }

        if policy.is_blocked(&identity.as_identity()) {
            match killer.kill_process(pid, true) {
                Ok(()) => terminated_pids.push(pid),
                Err(err) => warn!(pid, %err, "failed to kill blocked running process"),
            }
        }
    }

    terminated_pids.sort_unstable();
    terminated_pids
}

fn is_kernel_thread(proc_dir: &Path) -> bool {
    let Ok(stat) = fs::read_to_string(proc_dir.join("stat")) else {
        return false;
    };
    let Some((_, after_comm)) = stat.rsplit_once(") ") else {
        return false;
    };
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next();
    let ppid = fields.next().and_then(|s| s.parse::<u32>().ok());
    if ppid == Some(2) {
        return true;
    }
    // Field index 6 after `) ` (1-based field 9 in `/proc/<pid>/stat`) is `flags`.
    let flags = fields.nth(4).and_then(|s| s.parse::<u64>().ok());
    flags.is_some_and(|f| (f & PF_KTHREAD) != 0)
}

pub(crate) fn strip_deleted_suffix_str(raw: &str) -> &str {
    raw.strip_suffix(" (deleted)").unwrap_or(raw)
}

fn strip_deleted_suffix_path(path: PathBuf) -> PathBuf {
    match path.to_str() {
        Some(s) if s.ends_with(" (deleted)") => PathBuf::from(strip_deleted_suffix_str(s)),
        _ => path,
    }
}

pub(crate) fn read_exe_link(path: &Path) -> Option<PathBuf> {
    let target = fs::read_link(path).ok()?;
    Some(strip_deleted_suffix_path(target))
}

pub(crate) fn read_trimmed_file(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() { None } else { Some(trimmed.to_owned()) }
}

fn read_nul_entries(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect()
}

fn env_value<'a>(environ: &'a [String], key: &str) -> Option<&'a str> {
    for entry in environ {
        if let Some((k, v)) = entry.split_once('=')
            && k == key
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn extract_flatpak_id(
    environ: &[String],
    flatpak_info: Option<&str>,
    cgroup: Option<&str>,
    cmdline: &[String],
) -> Option<String> {
    if let Some(id) = env_value(environ, "FLATPAK_ID") {
        return Some(id.to_owned());
    }

    if let Some(info) = flatpak_info
        && let Some(id) = parse_flatpak_info_name(info)
    {
        return Some(id);
    }

    if let Some(cg) = cgroup
        && let Some(id) = parse_flatpak_id_from_cgroup(cg)
    {
        return Some(id);
    }

    parse_flatpak_id_from_cmdline(cmdline)
}

fn parse_flatpak_info_name(contents: &str) -> Option<String> {
    let mut in_application = false;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_application {
                break;
            }
            in_application = line == "[Application]";
            continue;
        }
        if in_application
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "name"
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn parse_flatpak_id_from_cgroup(cgroup: &str) -> Option<String> {
    for seg in cgroup_segments(cgroup) {
        let Some(rest) = seg.strip_prefix("app-flatpak-") else {
            continue;
        };
        let core = if let Some(stripped) = rest.strip_suffix(".scope") {
            stripped.rsplit_once('-').map_or(stripped, |(id, _)| id)
        } else if let Some(stripped) = rest.strip_suffix(".service") {
            stripped.split_once('@').map_or_else(|| stripped.trim_end_matches('-'), |(id, _)| id)
        } else {
            continue;
        };
        let unescaped = unescape_systemd_unit(core);
        if unescaped.contains('.') && !unescaped.is_empty() {
            return Some(unescaped);
        }
    }
    None
}

fn parse_flatpak_id_from_cmdline(cmdline: &[String]) -> Option<String> {
    let first = cmdline.first()?;
    let basename = Path::new(first).file_name().and_then(|s| s.to_str()).unwrap_or(first);
    if basename != "flatpak" {
        return None;
    }
    let rest: Vec<&str> = cmdline[1..].iter().map(String::as_str).collect();
    let app_id = extract_flatpak_run_app_id(&rest)?;
    if app_id.contains('.') { Some(app_id.to_owned()) } else { None }
}

fn extract_snap_name(environ: &[String], exe: Option<&Path>, cgroup: Option<&str>) -> Option<String> {
    if let Some(name) = env_value(environ, "SNAP_NAME") {
        return Some(name.to_owned());
    }
    if let Some(instance) = env_value(environ, "SNAP_INSTANCE_NAME") {
        let base = instance.split('_').next().unwrap_or(instance);
        if !base.is_empty() {
            return Some(base.to_owned());
        }
    }
    if let Some(exe_path) = exe
        && let Ok(rel) = exe_path.strip_prefix("/snap")
    {
        let mut comps = rel.components();
        if let Some(Component::Normal(first)) = comps.next()
            && comps.next().is_some()
            && let Some(name) = first.to_str()
            && name != "bin"
            && !name.is_empty()
        {
            return Some(name.to_owned());
        }
    }
    if let Some(cg) = cgroup {
        for seg in cgroup_segments(cg) {
            if let Some(rest) = seg.strip_prefix("snap.")
                && let Some(name) = rest.split('.').next()
                && !name.is_empty()
            {
                return Some(name.to_owned());
            }
        }
    }
    None
}

fn extract_appimage_path(environ: &[String], exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = env_value(environ, "APPIMAGE") {
        return Some(PathBuf::from(path));
    }
    if let Some(exe_path) = exe
        && exe_path.extension().and_then(|e| e.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("appimage"))
    {
        return Some(exe_path.to_path_buf());
    }
    None
}

fn extract_desktop_id(environ: &[String], cgroup: Option<&str>) -> Option<String> {
    for key in ["GIO_LAUNCHED_DESKTOP_FILE", "BAMF_DESKTOP_FILE_HINT"] {
        if let Some(val) = env_value(environ, key)
            && let Some(file_name) = Path::new(val).file_name().and_then(|s| s.to_str())
            && !file_name.is_empty()
        {
            return Some(file_name.to_owned());
        }
    }

    if let Some(cg) = cgroup {
        for seg in cgroup_segments(cg) {
            if seg.starts_with("app-flatpak-") {
                continue;
            }
            let Some(rest) = seg.strip_prefix("app-gnome-").or_else(|| seg.strip_prefix("app-")) else {
                continue;
            };
            let raw_id = if let Some(stripped) = rest.strip_suffix(".scope") {
                stripped.rsplit_once('-').map_or(stripped, |(id, _)| id)
            } else if let Some(stripped) = rest.strip_suffix(".service") {
                stripped.split_once('@').map_or_else(|| stripped.trim_end_matches('-'), |(id, _)| id)
            } else {
                continue;
            };
            let unescaped = unescape_systemd_unit(raw_id);
            if unescaped.is_empty() {
                continue;
            }
            return Some(ensure_desktop_suffix(&unescaped));
        }
    }

    None
}

fn ensure_desktop_suffix(id: &str) -> String {
    const SUFFIX: &str = ".desktop";
    let prefix_len = id.len().saturating_sub(SUFFIX.len());
    if id.len() >= SUFFIX.len() && id.is_char_boundary(prefix_len) && id[prefix_len..].eq_ignore_ascii_case(SUFFIX) {
        id.to_owned()
    } else {
        format!("{id}{SUFFIX}")
    }
}

fn cgroup_segments(cgroup: &str) -> impl Iterator<Item = &str> {
    cgroup.lines().flat_map(|line| {
        let path = line.rsplit_once(':').map_or(line, |(_, p)| p);
        path.split('/').rev().filter(|seg| !seg.is_empty())
    })
}

fn unescape_systemd_unit(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'x'
            && let Some(hi) = hex_val(bytes[i + 2])
            && let Some(lo) = hex_val(bytes[i + 3])
        {
            out.push((hi << 4) | lo);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;

    use bastion_core::{Block, BlockSettings, FrozenMode, FrozenSession, Mode, PolicySnapshot};
    use jiff::Timestamp;
    use jiff::civil::date;
    use tempfile::TempDir;
    use uuid::Uuid;

    use super::*;
    use crate::desktop::DesktopResolver;

    #[derive(Debug, Default)]
    struct MockKiller {
        killed: Mutex<Vec<(u32, bool)>>,
    }

    impl ProcessKiller for MockKiller {
        fn kill_process(&self, pid: u32, force: bool) -> Result<(), PlatformError> {
            self.killed.lock().expect("mock lock").push((pid, force));
            Ok(())
        }
    }

    fn write_proc_env(proc_dir: &Path, vars: &[&str]) {
        let mut bytes = Vec::new();
        for var in vars {
            bytes.extend_from_slice(var.as_bytes());
            bytes.push(0);
        }
        fs::write(proc_dir.join("environ"), bytes).expect("write environ");
    }

    fn write_proc_cmdline(proc_dir: &Path, args: &[&str]) {
        let mut bytes = Vec::new();
        for arg in args {
            bytes.extend_from_slice(arg.as_bytes());
            bytes.push(0);
        }
        fs::write(proc_dir.join("cmdline"), bytes).expect("write cmdline");
    }

    #[test]
    fn inspect_process_handles_exited_and_native_processes() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        assert!(inspect_process_in(root, 999, None, None, None).is_none());

        let p10 = root.join("10");
        fs::create_dir_all(&p10).expect("mkdir 10");
        symlink("/usr/bin/my-app (deleted)", p10.join("exe")).expect("exe symlink");

        let id = inspect_process_in(root, 10, None, None, None).expect("inspect pid 10");
        assert_eq!(id.exe, Some(PathBuf::from("/usr/bin/my-app")));
        assert_eq!(id.comm, "my-app");
    }

    #[test]
    fn inspect_process_extracts_flatpak_sources() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        // 1. FLATPAK_ID in environ.
        let p100 = root.join("100");
        fs::create_dir_all(&p100).expect("mkdir 100");
        fs::write(p100.join("comm"), "steam\n").expect("comm");
        write_proc_env(&p100, &["FLATPAK_ID=com.valvesoftware.Steam"]);
        let id100 = inspect_process_in(root, 100, None, None, None).expect("inspect 100");
        assert_eq!(id100.flatpak_id.as_deref(), Some("com.valvesoftware.Steam"));

        // 2. .flatpak-info fallback.
        let p101 = root.join("101");
        fs::create_dir_all(p101.join("root")).expect("mkdir 101");
        fs::write(p101.join("comm"), "signal\n").expect("comm");
        fs::write(p101.join("root/.flatpak-info"), "[Application]\nname=org.signal.Signal\nruntime=foo\n")
            .expect("flatpak-info");
        let id101 = inspect_process_in(root, 101, None, None, None).expect("inspect 101");
        assert_eq!(id101.flatpak_id.as_deref(), Some("org.signal.Signal"));

        // 3. cgroup app-flatpak-... fallback.
        let p102 = root.join("102");
        fs::create_dir_all(&p102).expect("mkdir 102");
        fs::write(p102.join("comm"), "discord\n").expect("comm");
        fs::write(
            p102.join("cgroup"),
            "0::/user.slice/user-1000.slice/app.slice/app-flatpak-com.discordapp.Discord-4421.scope\n",
        )
        .expect("cgroup");
        let id102 = inspect_process_in(root, 102, None, None, None).expect("inspect 102");
        assert_eq!(id102.flatpak_id.as_deref(), Some("com.discordapp.Discord"));

        // 4. flatpak run cmdline fallback.
        let p103 = root.join("103");
        fs::create_dir_all(&p103).expect("mkdir 103");
        fs::write(p103.join("comm"), "flatpak\n").expect("comm");
        write_proc_cmdline(&p103, &["/usr/bin/flatpak", "run", "--branch=stable", "org.mozilla.firefox"]);
        let id103 = inspect_process_in(root, 103, None, None, None).expect("inspect 103");
        assert_eq!(id103.flatpak_id.as_deref(), Some("org.mozilla.firefox"));
    }

    #[test]
    fn inspect_process_extracts_snap_appimage_and_desktop_ids() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        // Snap via SNAP_NAME + AppImage via APPIMAGE= + desktop via GIO_LAUNCHED_DESKTOP_FILE.
        let p200 = root.join("200");
        fs::create_dir_all(&p200).expect("mkdir 200");
        fs::write(p200.join("comm"), "obsidian\n").expect("comm");
        write_proc_env(
            &p200,
            &[
                "SNAP_NAME=discord",
                "APPIMAGE=/home/user/Applications/Obsidian-1.5.AppImage",
                "GIO_LAUNCHED_DESKTOP_FILE=/usr/share/applications/md.obsidian.Obsidian.desktop",
            ],
        );
        let id200 = inspect_process_in(root, 200, None, None, None).expect("inspect 200");
        assert_eq!(id200.snap_name.as_deref(), Some("discord"));
        assert_eq!(id200.appimage_path, Some(PathBuf::from("/home/user/Applications/Obsidian-1.5.AppImage")));
        assert_eq!(id200.desktop_id.as_deref(), Some("md.obsidian.Obsidian.desktop"));

        // Snap via /snap/<name>/<rev>/... exe + AppImage via .AppImage exe + desktop via cgroup `-.scope`.
        let p201 = root.join("201");
        fs::create_dir_all(&p201).expect("mkdir 201");
        fs::write(p201.join("comm"), "slack\n").expect("comm");
        fs::write(p201.join("cgroup"), "0::/user.slice/app.slice/app-gnome-org.gnome.Terminal-.scope\n")
            .expect("cgroup");
        let id201 = inspect_process_in(root, 201, Some(PathBuf::from("/snap/slack/123/usr/bin/slack")), None, None)
            .expect("inspect 201");
        assert_eq!(id201.snap_name.as_deref(), Some("slack"));
        assert_eq!(id201.desktop_id.as_deref(), Some("org.gnome.Terminal.desktop"));

        // Snap via cgroup + AppImage via exe extension + desktop via @uuid.service.
        let p202 = root.join("202");
        fs::create_dir_all(&p202).expect("mkdir 202");
        fs::write(p202.join("comm"), "app\n").expect("comm");
        fs::write(
            p202.join("cgroup"),
            "0::/user.slice/app.slice/snap.firefox.firefox-111.scope\n0::/user.slice/app-org.kde.kate@deadbeef.service\n",
        )
        .expect("cgroup");
        let id202 = inspect_process_in(root, 202, Some(PathBuf::from("/tmp/Tools/MyTool.AppImage")), None, None)
            .expect("inspect 202");
        assert_eq!(id202.snap_name.as_deref(), Some("firefox"));
        assert_eq!(id202.appimage_path, Some(PathBuf::from("/tmp/Tools/MyTool.AppImage")));
        assert_eq!(id202.desktop_id.as_deref(), Some("org.kde.kate.desktop"));
    }

    #[test]
    fn sha256_cache_computes_caches_and_bounds_entries() {
        let dir = TempDir::new().expect("tempdir");
        let bin = dir.path().join("tool");
        fs::write(&bin, b"hello bastion").expect("write bin");

        let cache = Mutex::new(Sha256Cache::new());
        let p300 = dir.path().join("300");
        fs::create_dir_all(&p300).expect("mkdir 300");
        fs::write(p300.join("comm"), "tool\n").expect("comm");
        symlink(&bin, p300.join("exe")).expect("exe");

        let id = inspect_process_in(dir.path(), 300, None, None, Some(&cache)).expect("inspect 300");
        // SHA-256 of "hello bastion":
        // echo -n "hello bastion" | sha256sum ->
        let expected_digest = {
            use std::fmt::Write as _;
            let mut ctx = Context::new(&SHA256);
            ctx.update(b"hello bastion");
            let mut hex = String::with_capacity(64);
            for b in ctx.finish().as_ref() {
                let _ = write!(hex, "{b:02x}");
            }
            hex
        };
        assert_eq!(id.sha256.as_deref(), Some(expected_digest.as_str()));
        assert_eq!(cache.lock().expect("lock").len(), 1);

        // Second lookup hits cache even if called with explicit hash_file.
        let id2 = inspect_process_in(dir.path(), 300, None, Some(&bin), Some(&cache)).expect("inspect 300 again");
        assert_eq!(id2.sha256, id.sha256);
        assert_eq!(cache.lock().expect("lock").len(), 1);

        // Verify bound eviction when reaching MAX_SHA256_CACHE_ENTRIES.
        {
            let mut guard = cache.lock().expect("lock");
            for i in 1..MAX_SHA256_CACHE_ENTRIES {
                guard.entries.insert((0, i as u64, 0, 0, 0), "00".repeat(32));
            }
            assert_eq!(guard.len(), MAX_SHA256_CACHE_ENTRIES);
        }
        let bin2 = dir.path().join("tool2");
        fs::write(&bin2, b"other").expect("write bin2");
        let digest2 = cache.lock().expect("lock").get_or_hash(&bin2);
        assert!(digest2.is_some());
        assert_eq!(cache.lock().expect("lock").len(), 1);
    }

    #[test]
    fn sweep_blocked_processes_skips_pid1_and_self_pid_and_kills_matches() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        for (pid, comm) in [(1, "steam"), (50, "steam"), (100, "steam"), (200, "bash")] {
            let p = root.join(pid.to_string());
            fs::create_dir_all(&p).expect("mkdir");
            fs::write(p.join("comm"), format!("{comm}\n")).expect("comm");
        }

        let mut settings = BlockSettings::new("apps");
        settings.mode = Mode::Blocklist;
        settings.app_rules = vec!["steam".parse().expect("rule")];
        let block = Block::new(Uuid::from_u128(1), settings);
        let snap = PolicySnapshot::from_blocks(&[block], date(2026, 12, 18).at(12, 0, 0, 0));
        let policy = CompiledAppPolicy::compile(snap, &DesktopResolver::with_dirs(Vec::new()));

        let cache = Mutex::new(Sha256Cache::new());
        let killer = MockKiller::default();
        let terminated_pids = sweep_blocked_processes_in(root, &policy, 50, &cache, &killer);

        assert_eq!(terminated_pids, vec![100]);
        assert_eq!(*killer.killed.lock().expect("lock"), vec![(100, true)]);
    }

    #[test]
    fn sweep_allowlist_skips_kernel_threads_and_essentials() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        // PID 2 (kthreadd): skipped even without stat.
        let p2 = root.join("2");
        fs::create_dir_all(&p2).expect("mkdir 2");
        fs::write(p2.join("comm"), "kthreadd\n").expect("comm");

        // Kernel thread with ppid=2 and PF_KTHREAD in stat.
        let p15 = root.join("15");
        fs::create_dir_all(&p15).expect("mkdir 15");
        fs::write(p15.join("comm"), "kworker/u16:2\n").expect("comm");
        fs::write(p15.join("stat"), "15 (kworker/u16:2) I 2 0 0 0 -1 69238880 0 0 0 0\n").expect("stat");

        // Zombie / kthread with empty cmdline and no exe.
        let p25 = root.join("25");
        fs::create_dir_all(&p25).expect("mkdir 25");
        fs::write(p25.join("comm"), "defunct-app\n").expect("comm");
        fs::write(p25.join("cmdline"), b"").expect("cmdline");

        // Essential system daemon.
        let p300 = root.join("300");
        fs::create_dir_all(&p300).expect("mkdir 300");
        fs::write(p300.join("comm"), "dbus-daemon\n").expect("comm");
        symlink("/usr/bin/dbus-daemon", p300.join("exe")).expect("exe");

        // Allowed user app.
        let p400 = root.join("400");
        fs::create_dir_all(&p400).expect("mkdir 400");
        fs::write(p400.join("comm"), "alacritty\n").expect("comm");
        symlink("/usr/bin/alacritty", p400.join("exe")).expect("exe");
        write_proc_cmdline(&p400, &["/usr/bin/alacritty"]);

        // Disallowed user app.
        let p500 = root.join("500");
        fs::create_dir_all(&p500).expect("mkdir 500");
        fs::write(p500.join("comm"), "steam\n").expect("comm");
        symlink("/usr/bin/steam", p500.join("exe")).expect("exe");
        write_proc_cmdline(&p500, &["/usr/bin/steam"]);

        let frozen = FrozenSession {
            mode: FrozenMode::Allowlist,
            started_at: Timestamp::from_second(100).expect("ts"),
            end: Timestamp::from_second(1000).expect("ts"),
            allowed_apps: vec!["alacritty".parse().expect("rule")],
        };
        let snap = PolicySnapshot::from_blocks_and_frozen(
            &[],
            date(2026, 12, 18).at(12, 0, 0, 0),
            Some(&frozen),
            Timestamp::from_second(500).expect("now"),
        );
        let policy = CompiledAppPolicy::compile(snap, &DesktopResolver::with_dirs(Vec::new()));

        let cache = Mutex::new(Sha256Cache::new());
        let killer = MockKiller::default();
        let terminated_pids = sweep_blocked_processes_in(root, &policy, 999, &cache, &killer);

        assert_eq!(terminated_pids, vec![500]);
        assert_eq!(*killer.killed.lock().expect("lock"), vec![(500, true)]);
    }
}
