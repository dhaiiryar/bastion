//! Linux browser native messaging host installation and legacy managed policy cleanup.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use bastion_platform::{BrowserKind, BrowserPolicyEnforcer, BrowserPolicyStatus, PlatformError};
use serde_json::{Map, Value, json};

/// Default Native Messaging Host name shared across Chromium and Firefox manifests.
pub const DEFAULT_NMH_HOST_NAME: &str = "com.bastion.nmh";
/// Default path to the Bastion Native Messaging Host binary.
pub const DEFAULT_NMH_BINARY_PATH: &str = "/usr/bin/bastion-nmh";
/// Default Chromium Web Store / deterministic extension ID for Bastion.
pub const DEFAULT_CHROMIUM_EXTENSION_ID: &str = "bahldbmnikijppohkddifjndcknjmdol";
/// Default Firefox extension ID for Bastion.
pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "bastion@bastion.local";
/// Filename used for Chromium-family managed policy drop-in files.
pub const POLICY_FILENAME: &str = "bastion.json";

const ALL_BROWSERS: [BrowserKind; 6] = [
    BrowserKind::Chrome,
    BrowserKind::Chromium,
    BrowserKind::Brave,
    BrowserKind::Edge,
    BrowserKind::Vivaldi,
    BrowserKind::Firefox,
];

/// Configuration for [`LinuxBrowserPolicyEnforcer`].
#[derive(Debug, Clone)]
pub struct BrowserPolicyConfig {
    /// Filesystem root under which browser policy and NMH directories are resolved.
    pub root_dir: PathBuf,
    /// Native Messaging Host identifier (`<nmh_host_name>.json`).
    pub nmh_host_name: String,
    /// Absolute path to the Native Messaging Host executable recorded inside NMH manifests.
    pub nmh_binary_path: PathBuf,
    /// Chromium extension ID to allow in NMH manifests and Chromium policies.
    pub chromium_extension_id: Option<String>,
    /// Optional CRX update URL used to force-install the Chromium extension.
    pub chromium_update_url: Option<String>,
    /// Firefox extension ID to allow in Mozilla NMH manifests and Firefox policies.
    pub firefox_extension_id: String,
    /// Optional XPI install URL used to force-install the Firefox extension.
    pub firefox_install_url: Option<String>,
    /// When `true`, write policies for all 6 supported browsers regardless of installation detection.
    pub manage_all_targets: bool,
}

impl Default for BrowserPolicyConfig {
    fn default() -> Self {
        Self {
            root_dir: PathBuf::from("/"),
            nmh_host_name: DEFAULT_NMH_HOST_NAME.to_owned(),
            nmh_binary_path: PathBuf::from(DEFAULT_NMH_BINARY_PATH),
            chromium_extension_id: Some(DEFAULT_CHROMIUM_EXTENSION_ID.to_owned()),
            chromium_update_url: None,
            firefox_extension_id: DEFAULT_FIREFOX_EXTENSION_ID.to_owned(),
            firefox_install_url: None,
            manage_all_targets: false,
        }
    }
}

/// Linux [`BrowserPolicyEnforcer`] managing Chromium-family and Firefox NMH manifests
/// and cleaning up legacy Bastion enterprise managed policy files.
#[derive(Debug)]
pub struct LinuxBrowserPolicyEnforcer {
    config: BrowserPolicyConfig,
    op_lock: Mutex<()>,
    active: AtomicBool,
    managed_browsers: Mutex<Vec<BrowserKind>>,
}

impl Default for LinuxBrowserPolicyEnforcer {
    fn default() -> Self {
        Self::system()
    }
}

impl LinuxBrowserPolicyEnforcer {
    /// Creates a policy enforcer using the provided [`BrowserPolicyConfig`].
    pub fn new(config: BrowserPolicyConfig) -> Self {
        Self {
            config,
            op_lock: Mutex::new(()),
            active: AtomicBool::new(false),
            managed_browsers: Mutex::new(Vec::new()),
        }
    }

    /// Creates a policy enforcer targeting the host root filesystem (`/`) with default settings.
    pub fn system() -> Self {
        Self::new(BrowserPolicyConfig::default())
    }

    fn resolve_targets(&self) -> Vec<BrowserKind> {
        if self.config.manage_all_targets {
            return ALL_BROWSERS.to_vec();
        }
        ALL_BROWSERS.iter().copied().filter(|&kind| is_browser_present(&self.config.root_dir, kind)).collect()
    }

    fn write_nmh_manifests(&self) -> Result<Vec<BrowserKind>, PlatformError> {
        let targets = self.resolve_targets();
        let nmh_filename = format!("{}.json", self.config.nmh_host_name);

        for &browser in &targets {
            if browser == BrowserKind::Firefox {
                let nmh_value = self.render_firefox_nmh();
                for nmh_path in firefox_nmh_paths(&self.config.root_dir, &nmh_filename) {
                    write_json_atomically(&nmh_path, &nmh_value)?;
                }
            } else if let Some(nmh_value) = self.render_chromium_nmh() {
                let nmh_path = chromium_nmh_path(&self.config.root_dir, browser, &nmh_filename);
                write_json_atomically(&nmh_path, &nmh_value)?;
            }
        }

        Ok(targets)
    }

    fn install_policies(&self) -> Result<(), PlatformError> {
        let targets = self.write_nmh_manifests()?;

        // Remove any legacy Bastion enterprise managed policy files so upgrading users
        // immediately drop "Managed by your organization" banners and policy locks.
        self.cleanup_legacy_policies()?;

        *self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner) = targets;
        self.active.store(true, Ordering::Release);
        Ok(())
    }

    fn cleanup_legacy_policies(&self) -> Result<(), PlatformError> {
        for browser in ALL_BROWSERS {
            if browser == BrowserKind::Firefox {
                let policy_path = firefox_policy_path(&self.config.root_dir);
                self.unmerge_firefox_policy(&policy_path)?;
            } else {
                let policy_path = chromium_policy_path(&self.config.root_dir, browser);
                remove_file_if_exists(&policy_path)?;
            }
        }
        Ok(())
    }

    fn remove_policies(&self) -> Result<(), PlatformError> {
        self.cleanup_legacy_policies()?;

        self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.active.store(false, Ordering::Release);
        Ok(())
    }

    fn render_chromium_nmh(&self) -> Option<Value> {
        let ext_id = self.config.chromium_extension_id.as_deref()?;
        Some(json!({
            "name": self.config.nmh_host_name,
            "description": "Bastion native messaging host",
            "path": self.config.nmh_binary_path,
            "type": "stdio",
            "allowed_origins": [format!("chrome-extension://{ext_id}/")],
        }))
    }

    fn render_firefox_nmh(&self) -> Value {
        json!({
            "name": self.config.nmh_host_name,
            "description": "Bastion native messaging host",
            "path": self.config.nmh_binary_path,
            "type": "stdio",
            "allowed_extensions": [self.config.firefox_extension_id],
        })
    }

    fn has_legacy_policy(&self) -> bool {
        ALL_BROWSERS.iter().any(|&browser| {
            if browser == BrowserKind::Firefox {
                self.firefox_has_legacy_bastion_keys(&firefox_policy_path(&self.config.root_dir))
            } else {
                chromium_policy_path(&self.config.root_dir, browser).exists()
            }
        })
    }

    fn firefox_has_legacy_bastion_keys(&self, path: &Path) -> bool {
        let Ok(Some(root)) = read_json_object_if_exists(path) else {
            return false;
        };
        let Some(policies) = root.get("policies").and_then(Value::as_object) else {
            return false;
        };

        policies.contains_key("DNSOverHTTPS")
            || policies.contains_key("BlockAboutAddons")
            || policies
                .get("ExtensionSettings")
                .and_then(Value::as_object)
                .is_some_and(|ext_settings| ext_settings.contains_key(&self.config.firefox_extension_id))
    }

    fn unmerge_firefox_policy(&self, path: &Path) -> Result<(), PlatformError> {
        let Some(mut root) = read_json_object_if_exists(path)? else {
            return Ok(());
        };

        let mut modified = false;
        let mut remove_policies_key = false;

        if let Some(policies_val) = root.get_mut("policies") {
            let policies = policies_val
                .as_object_mut()
                .ok_or_else(|| invalid_json_error(path, "expected `policies` field to be a JSON object"))?;

            if policies.remove("DNSOverHTTPS").is_some() {
                modified = true;
            }
            if policies.remove("BlockAboutAddons").is_some() {
                modified = true;
            }

            let mut remove_ext_settings = false;
            if let Some(ext_settings_val) = policies.get_mut("ExtensionSettings") {
                let ext_settings = ext_settings_val.as_object_mut().ok_or_else(|| {
                    invalid_json_error(path, "expected `policies.ExtensionSettings` to be a JSON object")
                })?;
                if ext_settings.remove(&self.config.firefox_extension_id).is_some() {
                    modified = true;
                }
                if ext_settings.is_empty() {
                    remove_ext_settings = true;
                }
            }
            if remove_ext_settings {
                policies.remove("ExtensionSettings");
                modified = true;
            }

            if policies.is_empty() {
                remove_policies_key = true;
            }
        }

        if remove_policies_key {
            root.remove("policies");
            modified = true;
        }

        if root.is_empty() {
            return remove_file_if_exists(path);
        }

        if modified {
            write_json_atomically(path, &Value::Object(root))?;
        }
        Ok(())
    }
}

impl BrowserPolicyEnforcer for LinuxBrowserPolicyEnforcer {
    fn apply(&self, enforce: bool) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("browser policy enforcer op lock poisoned");
        if enforce {
            self.install_policies()
        } else {
            self.remove_policies()?;
            self.write_nmh_manifests()?;
            Ok(())
        }
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("browser policy enforcer op lock poisoned");
        self.remove_policies()
    }

    fn status(&self) -> BrowserPolicyStatus {
        let active = self.active.load(Ordering::Acquire);
        let managed_browsers = self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner).clone();
        BrowserPolicyStatus { active, managed_browsers, detail: None }
    }

    fn repair(&self, enforce: bool) -> Result<bool, PlatformError> {
        if !enforce {
            return Ok(false);
        }

        let _guard = self.op_lock.lock().expect("browser policy enforcer op lock poisoned");
        let targets = self.resolve_targets();
        let nmh_filename = format!("{}.json", self.config.nmh_host_name);
        let mut needs_repair = self.has_legacy_policy();

        if !needs_repair {
            let chromium_nmh = self.render_chromium_nmh();
            let firefox_nmh = self.render_firefox_nmh();

            for browser in targets {
                if browser == BrowserKind::Firefox {
                    for nmh_path in firefox_nmh_paths(&self.config.root_dir, &nmh_filename) {
                        if !json_file_matches(&nmh_path, &firefox_nmh) {
                            needs_repair = true;
                            break;
                        }
                    }
                } else if let Some(ref expected) = chromium_nmh {
                    let nmh_path = chromium_nmh_path(&self.config.root_dir, browser, &nmh_filename);
                    if !json_file_matches(&nmh_path, expected) {
                        needs_repair = true;
                    }
                }
                if needs_repair {
                    break;
                }
            }
        }

        if needs_repair {
            self.install_policies()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn managed_paths(&self) -> Vec<PathBuf> {
        if !self.active.load(Ordering::Acquire) {
            return Vec::new();
        }
        let nmh_filename = format!("{}.json", self.config.nmh_host_name);
        let browsers = self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut paths = Vec::new();
        for &browser in browsers.iter() {
            if browser == BrowserKind::Firefox {
                paths.extend(firefox_nmh_paths(&self.config.root_dir, &nmh_filename));
            } else if self.config.chromium_extension_id.is_some() {
                paths.push(chromium_nmh_path(&self.config.root_dir, browser, &nmh_filename));
            }
        }
        paths
    }

    fn shutdown_preserving_files(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().expect("browser policy enforcer op lock poisoned");
        self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.active.store(false, Ordering::Release);
        Ok(())
    }
}

fn chromium_base_dir(browser: BrowserKind) -> &'static str {
    match browser {
        BrowserKind::Chrome => "etc/opt/chrome",
        BrowserKind::Chromium => "etc/chromium",
        BrowserKind::Brave => "etc/brave",
        BrowserKind::Edge => "etc/opt/edge",
        BrowserKind::Vivaldi => "etc/vivaldi",
        BrowserKind::Firefox => "etc/firefox",
    }
}

fn chromium_policy_path(root_dir: &Path, browser: BrowserKind) -> PathBuf {
    root_dir.join(chromium_base_dir(browser)).join("policies/managed").join(POLICY_FILENAME)
}

fn chromium_nmh_path(root_dir: &Path, browser: BrowserKind, nmh_filename: &str) -> PathBuf {
    root_dir.join(chromium_base_dir(browser)).join("native-messaging-hosts").join(nmh_filename)
}

fn firefox_policy_path(root_dir: &Path) -> PathBuf {
    root_dir.join("etc/firefox/policies/policies.json")
}

fn firefox_nmh_paths(root_dir: &Path, nmh_filename: &str) -> Vec<PathBuf> {
    let mut paths = vec![root_dir.join("usr/lib/mozilla/native-messaging-hosts").join(nmh_filename)];
    if root_dir.join("usr/lib64").exists() {
        paths.push(root_dir.join("usr/lib64/mozilla/native-messaging-hosts").join(nmh_filename));
    }
    paths
}

fn is_browser_present(root_dir: &Path, browser: BrowserKind) -> bool {
    if root_dir.join(chromium_base_dir(browser)).exists() {
        return true;
    }

    let (bin_names, extra_paths): (&[&str], &[&str]) = match browser {
        BrowserKind::Chrome => (
            &["chrome", "google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable"],
            &[
                "opt/google/chrome",
                "var/lib/flatpak/app/com.google.Chrome",
                "var/lib/flatpak/exports/bin/com.google.Chrome",
            ],
        ),
        BrowserKind::Chromium => (
            &["chromium", "chromium-browser"],
            &[
                "opt/chromium",
                "var/lib/flatpak/app/org.chromium.Chromium",
                "var/lib/flatpak/exports/bin/org.chromium.Chromium",
                "snap/bin/chromium",
                "snap/chromium",
            ],
        ),
        BrowserKind::Brave => (
            &["brave", "brave-browser", "brave-browser-stable"],
            &[
                "opt/brave.com/brave",
                "var/lib/flatpak/app/com.brave.Browser",
                "var/lib/flatpak/exports/bin/com.brave.Browser",
                "snap/bin/brave",
                "snap/brave",
            ],
        ),
        BrowserKind::Edge => (
            &["msedge", "microsoft-edge", "microsoft-edge-stable"],
            &[
                "opt/microsoft/msedge",
                "var/lib/flatpak/app/com.microsoft.Edge",
                "var/lib/flatpak/exports/bin/com.microsoft.Edge",
            ],
        ),
        BrowserKind::Vivaldi => (
            &["vivaldi-bin", "vivaldi", "vivaldi-stable"],
            &[
                "opt/vivaldi",
                "var/lib/flatpak/app/com.vivaldi.Vivaldi",
                "var/lib/flatpak/exports/bin/com.vivaldi.Vivaldi",
            ],
        ),
        BrowserKind::Firefox => (
            &["firefox", "firefox-bin", "firefox-esr", "firefox-developer-edition", "firefox-nightly"],
            &[
                "opt/firefox",
                "usr/lib/firefox",
                "usr/lib/firefox-esr",
                "usr/lib/mozilla",
                "usr/lib64/mozilla",
                "var/lib/flatpak/exports/bin/org.mozilla.firefox",
                "var/lib/flatpak/app/org.mozilla.firefox",
                "snap/bin/firefox",
                "snap/firefox",
            ],
        ),
    };

    bin_names.iter().any(|name| {
        root_dir.join("usr/bin").join(name).exists()
            || root_dir.join("usr/local/bin").join(name).exists()
            || root_dir.join("opt").join(name).exists()
    }) || extra_paths.iter().any(|subpath| root_dir.join(subpath).exists())
}

fn json_file_matches(path: &Path, expected: &Value) -> bool {
    let Ok(contents) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(&contents) else {
        return false;
    };
    value == *expected
}

fn read_json_object_if_exists(path: &Path) -> Result<Option<Map<String, Value>>, PlatformError> {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(PlatformError::Io(err)),
    };

    let value: Value = serde_json::from_str(&contents)
        .map_err(|err| invalid_json_error(path, &format!("invalid JSON in {}: {err}", path.display())))?;

    match value {
        Value::Object(map) => Ok(Some(map)),
        _ => Err(invalid_json_error(path, &format!("expected top-level JSON object in {}", path.display()))),
    }
}

fn invalid_json_error(path: &Path, message: &str) -> PlatformError {
    PlatformError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{}: {message}", path.display())))
}

fn remove_file_if_exists(path: &Path) -> Result<(), PlatformError> {
    crate::immutable::set_immutable_best_effort(path, false);
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

fn write_json_atomically(path: &Path, value: &Value) -> Result<(), PlatformError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| PlatformError::Io(std::io::Error::other(format!("JSON serialization failed: {err}"))))?;
    bytes.push(b'\n');

    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(&bytes)?;
    temp.flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temp.as_file().set_permissions(fs::Permissions::from_mode(0o644))?;
    }

    crate::immutable::set_immutable_best_effort(path, false);
    temp.persist(path).map_err(|err| PlatformError::Io(err.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn test_config(root: &Path) -> BrowserPolicyConfig {
        BrowserPolicyConfig { root_dir: root.to_path_buf(), manage_all_targets: true, ..BrowserPolicyConfig::default() }
    }

    #[test]
    fn apply_installs_nmh_only_without_managed_policy_files() {
        let dir = TempDir::new().expect("create temp dir");
        fs::create_dir_all(dir.path().join("usr/lib64")).expect("create lib64");
        let mut config = test_config(dir.path());
        config.chromium_update_url = Some("https://clients2.google.com/service/update2/crx".to_owned());

        let enforcer = LinuxBrowserPolicyEnforcer::new(config);
        enforcer.apply(true).expect("apply nmh manifests");

        let status = enforcer.status();
        assert!(status.active);
        assert_eq!(status.managed_browsers, ALL_BROWSERS.to_vec());

        // No Chromium managed policies or Firefox policies.json are created.
        for browser in
            [BrowserKind::Chrome, BrowserKind::Chromium, BrowserKind::Brave, BrowserKind::Edge, BrowserKind::Vivaldi]
        {
            assert!(!chromium_policy_path(dir.path(), browser).exists());
        }
        assert!(!firefox_policy_path(dir.path()).exists());

        let brave_nmh_path = dir.path().join("etc/brave/native-messaging-hosts/com.bastion.nmh.json");
        let brave_nmh: Value =
            serde_json::from_str(&fs::read_to_string(&brave_nmh_path).expect("read nmh")).expect("parse nmh");
        assert_eq!(
            brave_nmh,
            json!({
                "name": DEFAULT_NMH_HOST_NAME,
                "description": "Bastion native messaging host",
                "path": DEFAULT_NMH_BINARY_PATH,
                "type": "stdio",
                "allowed_origins": [format!("chrome-extension://{DEFAULT_CHROMIUM_EXTENSION_ID}/")],
            })
        );

        let ff_nmh_lib = dir.path().join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json");
        let ff_nmh_lib64 = dir.path().join("usr/lib64/mozilla/native-messaging-hosts/com.bastion.nmh.json");
        let ff_nmh: Value =
            serde_json::from_str(&fs::read_to_string(&ff_nmh_lib).expect("read ff nmh")).expect("parse ff nmh");
        assert_eq!(
            ff_nmh,
            json!({
                "name": DEFAULT_NMH_HOST_NAME,
                "description": "Bastion native messaging host",
                "path": DEFAULT_NMH_BINARY_PATH,
                "type": "stdio",
                "allowed_extensions": [DEFAULT_FIREFOX_EXTENSION_ID],
            })
        );
        assert!(ff_nmh_lib64.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&brave_nmh_path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);
        }

        // Shutdown clears active state while preserving NMH manifests.
        enforcer.shutdown().expect("shutdown");
        assert!(!enforcer.status().active);
        assert_eq!(enforcer.status().managed_browsers, Vec::new());
        assert!(brave_nmh_path.exists());
        assert!(ff_nmh_lib.exists());
        assert!(ff_nmh_lib64.exists());
    }

    #[test]
    fn apply_cleans_up_legacy_chromium_and_firefox_policies_preserving_third_party_keys() {
        let dir = TempDir::new().expect("create temp dir");
        let chrome_policy_path = chromium_policy_path(dir.path(), BrowserKind::Chrome);
        fs::create_dir_all(chrome_policy_path.parent().expect("parent")).expect("mkdir");
        fs::write(&chrome_policy_path, "{ \"DnsOverHttpsMode\": \"off\" }\n").expect("seed chrome policy");

        let ff_policy_path = firefox_policy_path(dir.path());
        fs::create_dir_all(ff_policy_path.parent().expect("parent")).expect("mkdir");
        fs::write(
            &ff_policy_path,
            serde_json::to_string_pretty(&json!({
                "_admin_note": "do not delete",
                "policies": {
                    "DisableTelemetry": true,
                    "DNSOverHTTPS": { "Enabled": false, "Locked": true },
                    "BlockAboutAddons": true,
                    "ExtensionSettings": {
                        "ublock0@rayhill.net": {
                            "installation_mode": "force_installed"
                        },
                        DEFAULT_FIREFOX_EXTENSION_ID: {
                            "installation_mode": "force_installed",
                            "install_url": "file:///usr/share/bastion/bastion.xpi",
                            "private_browsing": true,
                        }
                    }
                }
            }))
            .expect("serialize seed"),
        )
        .expect("seed policies.json");

        let enforcer = LinuxBrowserPolicyEnforcer::new(test_config(dir.path()));
        enforcer.apply(true).expect("apply cleans legacy policies");

        // Legacy Chromium bastion.json is removed.
        assert!(!chrome_policy_path.exists());

        // Bastion keys are unmerged from Firefox policies.json while unrelated entries stay intact.
        let cleaned: Value =
            serde_json::from_str(&fs::read_to_string(&ff_policy_path).expect("read cleaned")).expect("parse");
        assert_eq!(
            cleaned,
            json!({
                "_admin_note": "do not delete",
                "policies": {
                    "DisableTelemetry": true,
                    "ExtensionSettings": {
                        "ublock0@rayhill.net": {
                            "installation_mode": "force_installed"
                        }
                    }
                }
            })
        );

        // NMH manifests are still installed.
        assert!(dir.path().join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json").exists());
        assert!(dir.path().join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json").exists());
    }

    #[test]
    fn firefox_policy_file_removed_when_only_legacy_bastion_keys_present() {
        let dir = TempDir::new().expect("create temp dir");
        let policy_path = firefox_policy_path(dir.path());
        fs::create_dir_all(policy_path.parent().expect("parent")).expect("mkdir");
        fs::write(
            &policy_path,
            serde_json::to_string_pretty(&json!({
                "policies": {
                    "DNSOverHTTPS": { "Enabled": false, "Locked": true },
                    "BlockAboutAddons": true,
                    "ExtensionSettings": {
                        DEFAULT_FIREFOX_EXTENSION_ID: { "private_browsing": true }
                    }
                }
            }))
            .expect("serialize"),
        )
        .expect("seed legacy firefox policy");

        let enforcer = LinuxBrowserPolicyEnforcer::new(test_config(dir.path()));
        enforcer.apply(true).expect("apply removes empty legacy policies.json");
        assert!(!policy_path.exists());
    }

    #[test]
    fn firefox_invalid_existing_policies_json_returns_error_without_clobbering() {
        let dir = TempDir::new().expect("create temp dir");
        let policy_path = firefox_policy_path(dir.path());
        fs::create_dir_all(policy_path.parent().expect("parent")).expect("mkdir");
        fs::write(&policy_path, "{ not valid json").expect("write invalid");

        let enforcer = LinuxBrowserPolicyEnforcer::new(test_config(dir.path()));
        let err = enforcer.apply(true).expect_err("must reject invalid JSON");
        assert!(matches!(err, PlatformError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidData));
        assert_eq!(fs::read_to_string(&policy_path).expect("read preserved"), "{ not valid json");
    }

    #[test]
    fn repeated_apply_and_unapply_are_idempotent() {
        let dir = TempDir::new().expect("create temp dir");
        let enforcer = LinuxBrowserPolicyEnforcer::new(test_config(dir.path()));

        enforcer.apply(false).expect("initial unapply");
        enforcer.apply(true).expect("first apply");
        enforcer.apply(true).expect("second apply");
        assert!(enforcer.status().active);

        enforcer.apply(false).expect("first unapply");
        enforcer.apply(false).expect("second unapply");
        enforcer.shutdown().expect("shutdown after unapply");
        assert!(!enforcer.status().active);
    }

    #[test]
    fn target_auto_detection_respects_manage_all_targets_flag() {
        let dir = TempDir::new().expect("create temp dir");
        fs::create_dir_all(dir.path().join("etc/brave")).expect("create brave dir");
        fs::create_dir_all(dir.path().join("usr/bin")).expect("create usr/bin");
        fs::write(dir.path().join("usr/bin/firefox-esr"), b"").expect("create firefox-esr stub");
        fs::create_dir_all(dir.path().join("opt/vivaldi")).expect("create opt/vivaldi");

        let config = BrowserPolicyConfig {
            root_dir: dir.path().to_path_buf(),
            manage_all_targets: false,
            ..BrowserPolicyConfig::default()
        };
        let enforcer = LinuxBrowserPolicyEnforcer::new(config);
        enforcer.apply(true).expect("apply detected targets");

        assert_eq!(
            enforcer.status().managed_browsers,
            vec![BrowserKind::Brave, BrowserKind::Vivaldi, BrowserKind::Firefox]
        );
        assert!(dir.path().join("etc/brave/native-messaging-hosts/com.bastion.nmh.json").exists());
        assert!(dir.path().join("etc/vivaldi/native-messaging-hosts/com.bastion.nmh.json").exists());
        assert!(dir.path().join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json").exists());
        assert!(!dir.path().join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json").exists());
        assert!(!dir.path().join("etc/chromium/native-messaging-hosts/com.bastion.nmh.json").exists());
        assert!(!dir.path().join("etc/opt/edge/native-messaging-hosts/com.bastion.nmh.json").exists());
        assert!(!dir.path().join("etc/brave/policies/managed/bastion.json").exists());
        assert!(!dir.path().join("etc/vivaldi/policies/managed/bastion.json").exists());
        assert!(!dir.path().join("etc/firefox/policies/policies.json").exists());
    }

    #[test]
    fn repair_restores_deleted_and_tampered_nmh_and_cleans_legacy_policies() {
        let dir = TempDir::new().expect("create temp dir");
        fs::create_dir_all(dir.path().join("usr/lib64")).expect("create lib64");
        let enforcer = LinuxBrowserPolicyEnforcer::new(test_config(dir.path()));
        assert_eq!(enforcer.managed_paths(), Vec::<PathBuf>::new());

        enforcer.apply(true).expect("initial apply");
        let paths = enforcer.managed_paths();
        // 5 Chromium browsers + 2 Firefox NMH dirs (usr/lib + usr/lib64).
        assert_eq!(paths.len(), 7);
        assert!(paths.iter().all(|p| p.ends_with("com.bastion.nmh.json")));
        assert!(!enforcer.repair(false).expect("repair disabled"));
        assert!(!enforcer.repair(true).expect("repair intact"));

        // Delete a Chromium NMH manifest and verify repair restores it.
        let chrome_nmh_path = dir.path().join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json");
        fs::remove_file(&chrome_nmh_path).expect("delete chrome nmh");
        assert!(enforcer.repair(true).expect("repair deleted chrome nmh"));
        assert!(chrome_nmh_path.exists());
        assert!(!enforcer.repair(true).expect("no repair after restore"));

        // Tamper a Chromium NMH manifest and verify repair restores it.
        let brave_nmh_path = dir.path().join("etc/brave/native-messaging-hosts/com.bastion.nmh.json");
        fs::write(&brave_nmh_path, "{ \"path\": \"/bin/false\" }\n").expect("tamper brave nmh");
        assert!(enforcer.repair(true).expect("repair tampered brave nmh"));
        let repaired_brave: Value =
            serde_json::from_str(&fs::read_to_string(&brave_nmh_path).expect("read brave")).expect("parse brave");
        assert_eq!(repaired_brave["path"], json!(DEFAULT_NMH_BINARY_PATH));

        // Corrupt a Firefox NMH manifest and verify repair recovers it.
        let ff_nmh_path = dir.path().join("usr/lib64/mozilla/native-messaging-hosts/com.bastion.nmh.json");
        fs::write(&ff_nmh_path, "{ corrupt json").expect("corrupt firefox nmh");
        assert!(enforcer.repair(true).expect("repair corrupt firefox nmh"));
        let recovered_ff: Value =
            serde_json::from_str(&fs::read_to_string(&ff_nmh_path).expect("read recovered ff")).expect("parse");
        assert_eq!(recovered_ff["allowed_extensions"], json!([DEFAULT_FIREFOX_EXTENSION_ID]));
        assert!(!enforcer.repair(true).expect("intact after recovery"));

        // Re-introducing a legacy Chromium bastion.json is cleaned up by repair.
        let chrome_policy_path = chromium_policy_path(dir.path(), BrowserKind::Chrome);
        fs::create_dir_all(chrome_policy_path.parent().expect("parent")).expect("mkdir");
        fs::write(&chrome_policy_path, "{}").expect("re-create legacy policy");
        assert!(enforcer.repair(true).expect("repair removes legacy chrome policy"));
        assert!(!chrome_policy_path.exists());
        assert!(!enforcer.repair(true).expect("intact after legacy cleanup"));

        // Re-introducing legacy Bastion keys in Firefox policies.json is cleaned up while preserving admin keys.
        let ff_policy_path = firefox_policy_path(dir.path());
        fs::create_dir_all(ff_policy_path.parent().expect("parent")).expect("mkdir");
        fs::write(
            &ff_policy_path,
            serde_json::to_string_pretty(&json!({
                "_admin_note": "keep me",
                "policies": {
                    "BlockAboutAddons": true,
                    "DisableTelemetry": true
                }
            }))
            .expect("serialize"),
        )
        .expect("re-create legacy ff policy");
        assert!(enforcer.repair(true).expect("repair cleans legacy firefox policy"));
        let cleaned_ff: Value =
            serde_json::from_str(&fs::read_to_string(&ff_policy_path).expect("read ff")).expect("parse ff");
        assert_eq!(
            cleaned_ff,
            json!({
                "_admin_note": "keep me",
                "policies": {
                    "DisableTelemetry": true
                }
            })
        );
        assert!(!enforcer.repair(true).expect("intact after ff legacy cleanup"));
    }

    #[test]
    fn firefox_detection_covers_flatpak_snap_and_mozilla_dirs() {
        let cases = [
            "var/lib/flatpak/exports/bin/org.mozilla.firefox",
            "var/lib/flatpak/app/org.mozilla.firefox",
            "snap/bin/firefox",
            "usr/lib/mozilla",
        ];

        for subpath in cases {
            let dir = TempDir::new().expect("create temp dir");
            fs::create_dir_all(dir.path().join(subpath)).expect("create firefox indicator");
            assert!(is_browser_present(dir.path(), BrowserKind::Firefox), "expected Firefox detected for {subpath}");

            let config = BrowserPolicyConfig {
                root_dir: dir.path().to_path_buf(),
                manage_all_targets: false,
                ..BrowserPolicyConfig::default()
            };
            let enforcer = LinuxBrowserPolicyEnforcer::new(config);
            enforcer.apply(true).expect("apply detected firefox target");

            assert_eq!(enforcer.status().managed_browsers, vec![BrowserKind::Firefox], "subpath={subpath}");
            assert!(dir.path().join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json").exists());
        }

        // Empty temp root must not detect Firefox when manage_all_targets is false.
        let empty = TempDir::new().expect("create empty temp dir");
        assert!(!is_browser_present(empty.path(), BrowserKind::Firefox));
        let enforcer = LinuxBrowserPolicyEnforcer::new(BrowserPolicyConfig {
            root_dir: empty.path().to_path_buf(),
            manage_all_targets: false,
            ..BrowserPolicyConfig::default()
        });
        enforcer.apply(true).expect("apply on empty root");
        assert_eq!(enforcer.status().managed_browsers, Vec::new());
        assert!(!empty.path().join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json").exists());
    }

    #[test]
    fn shutdown_preserving_files_clears_state_without_deleting_nmh() {
        let dir = TempDir::new().expect("create temp dir");
        let enforcer = LinuxBrowserPolicyEnforcer::new(test_config(dir.path()));
        enforcer.apply(true).expect("apply");

        let chrome_nmh_path = dir.path().join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json");
        let ff_nmh_path = dir.path().join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json");
        assert!(chrome_nmh_path.exists());
        assert!(ff_nmh_path.exists());

        enforcer.shutdown_preserving_files().expect("shutdown preserving files");
        let status = enforcer.status();
        assert!(!status.active);
        assert_eq!(status.managed_browsers, Vec::new());
        assert_eq!(enforcer.managed_paths(), Vec::<PathBuf>::new());
        assert!(chrome_nmh_path.exists());
        assert!(ff_nmh_path.exists());
    }

    #[test]
    fn apply_false_installs_nmh_manifests_while_keeping_inactive_status() {
        let dir = TempDir::new().expect("create temp dir");
        fs::create_dir_all(dir.path().join("etc/brave")).expect("create brave dir");
        fs::create_dir_all(dir.path().join("usr/bin")).expect("create usr/bin");
        fs::write(dir.path().join("usr/bin/firefox"), b"").expect("create firefox stub");

        let config = BrowserPolicyConfig {
            root_dir: dir.path().to_path_buf(),
            manage_all_targets: false,
            ..BrowserPolicyConfig::default()
        };
        let enforcer = LinuxBrowserPolicyEnforcer::new(config);
        enforcer.apply(false).expect("apply(false)");

        let status = enforcer.status();
        assert!(!status.active);
        assert_eq!(status.managed_browsers, Vec::new());

        let ff_nmh_path = dir.path().join("usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json");
        let brave_nmh_path = dir.path().join("etc/brave/native-messaging-hosts/com.bastion.nmh.json");
        assert!(ff_nmh_path.exists());
        assert!(brave_nmh_path.exists());
        assert!(!dir.path().join("etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json").exists());
    }
}
