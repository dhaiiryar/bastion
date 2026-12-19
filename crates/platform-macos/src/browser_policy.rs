//! macOS browser Native Messaging Host (NMH) manifest installation and legacy policy cleanup.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use bastion_platform::{BrowserKind, BrowserPolicyEnforcer, BrowserPolicyStatus, PlatformError};
use serde_json::{Map, Value, json};

/// Default Native Messaging Host name shared across Chromium and Firefox manifests.
pub const DEFAULT_NMH_HOST_NAME: &str = "com.bastion.nmh";
/// Default path to the Bastion Native Messaging Host binary on macOS.
pub const DEFAULT_NMH_BINARY_PATH: &str = "/usr/local/bin/bastion-nmh";
/// Default Chromium Web Store / deterministic extension ID for Bastion.
pub const DEFAULT_CHROMIUM_EXTENSION_ID: &str = "bahldbmnikijppohkddifjndcknjmdol";
/// Default Firefox extension ID for Bastion.
pub const DEFAULT_FIREFOX_EXTENSION_ID: &str = "bastion@bastion.local";

const ALL_BROWSERS: [BrowserKind; 6] = [
    BrowserKind::Chrome,
    BrowserKind::Chromium,
    BrowserKind::Brave,
    BrowserKind::Edge,
    BrowserKind::Vivaldi,
    BrowserKind::Firefox,
];

/// Configuration for [`MacosBrowserPolicyEnforcer`].
#[derive(Debug, Clone)]
pub struct MacosBrowserPolicyConfig {
    /// Filesystem root under which `/Library` and `/Applications` policy and NMH paths are resolved.
    pub root_dir: PathBuf,
    /// Native Messaging Host identifier (`<nmh_host_name>.json`).
    pub nmh_host_name: String,
    /// Absolute path to the Native Messaging Host executable recorded inside NMH manifests.
    pub nmh_binary_path: PathBuf,
    /// Chromium extension ID to allow in NMH manifests and Chromium `.plist` policies.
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

impl Default for MacosBrowserPolicyConfig {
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

/// Escapes special XML characters (`&`, `<`, `>`, `"`, `'`) for safe plist serialization.
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// macOS [`BrowserPolicyEnforcer`] installing Native Messaging Host manifests and cleaning up legacy managed policies.
#[derive(Debug)]
pub struct MacosBrowserPolicyEnforcer {
    config: MacosBrowserPolicyConfig,
    op_lock: Mutex<()>,
    active: AtomicBool,
    managed_browsers: Mutex<Vec<BrowserKind>>,
}

impl Default for MacosBrowserPolicyEnforcer {
    fn default() -> Self {
        Self::system()
    }
}

impl MacosBrowserPolicyEnforcer {
    /// Creates a policy enforcer using the provided [`MacosBrowserPolicyConfig`].
    pub fn new(config: MacosBrowserPolicyConfig) -> Self {
        Self {
            config,
            op_lock: Mutex::new(()),
            active: AtomicBool::new(false),
            managed_browsers: Mutex::new(Vec::new()),
        }
    }

    /// Creates a policy enforcer targeting the host root filesystem (`/`) with default settings.
    pub fn system() -> Self {
        Self::new(MacosBrowserPolicyConfig::default())
    }

    fn resolve_targets(&self) -> Vec<BrowserKind> {
        if self.config.manage_all_targets {
            return ALL_BROWSERS.to_vec();
        }
        ALL_BROWSERS.iter().copied().filter(|&kind| is_browser_present(&self.config.root_dir, kind)).collect()
    }

    fn install_policies(&self) -> Result<(), PlatformError> {
        let targets = self.resolve_targets();
        let nmh_filename = format!("{}.json", self.config.nmh_host_name);

        self.cleanup_legacy_policies()?;

        for &browser in &targets {
            if browser == BrowserKind::Firefox {
                let nmh_value = self.render_firefox_nmh();
                let nmh_path = firefox_nmh_path(&self.config.root_dir, &nmh_filename);
                write_json_atomically(&nmh_path, &nmh_value)?;
            } else if let Some(nmh_value) = self.render_chromium_nmh() {
                let nmh_path = chromium_nmh_path(&self.config.root_dir, browser, &nmh_filename);
                write_json_atomically(&nmh_path, &nmh_value)?;
            }
        }

        *self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner) = targets;
        self.active.store(true, Ordering::Release);
        Ok(())
    }

    fn cleanup_legacy_policies(&self) -> Result<bool, PlatformError> {
        let mut cleaned = false;
        for browser in ALL_BROWSERS {
            if browser == BrowserKind::Firefox {
                let policies_json_path = firefox_policies_json_path(&self.config.root_dir);
                if self.unmerge_firefox_policy(&policies_json_path)? {
                    cleaned = true;
                }
                let plist_path = firefox_plist_path(&self.config.root_dir);
                if remove_file_if_exists(&plist_path)? {
                    cleaned = true;
                }
            } else {
                let plist_path = chromium_plist_path(&self.config.root_dir, browser);
                if remove_file_if_exists(&plist_path)? {
                    cleaned = true;
                }
            }
        }
        Ok(cleaned)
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

    fn unmerge_firefox_policy(&self, path: &Path) -> Result<bool, PlatformError> {
        let Some(mut root) = read_json_object_if_exists(path)? else {
            return Ok(false);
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
        Ok(modified)
    }
}

impl BrowserPolicyEnforcer for MacosBrowserPolicyEnforcer {
    fn apply(&self, enforce: bool) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        if enforce { self.install_policies() } else { self.remove_policies() }
    }

    fn shutdown(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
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

        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let cleaned_legacy = self.cleanup_legacy_policies()?;
        let targets = self.resolve_targets();
        let nmh_filename = format!("{}.json", self.config.nmh_host_name);
        let mut needs_repair = false;

        for browser in targets {
            if browser == BrowserKind::Firefox {
                let nmh_path = firefox_nmh_path(&self.config.root_dir, &nmh_filename);
                if !json_file_matches(&nmh_path, &self.render_firefox_nmh()) {
                    needs_repair = true;
                }
            } else if let Some(expected_nmh) = self.render_chromium_nmh() {
                let nmh_path = chromium_nmh_path(&self.config.root_dir, browser, &nmh_filename);
                if !json_file_matches(&nmh_path, &expected_nmh) {
                    needs_repair = true;
                }
            }
        }

        if needs_repair {
            self.install_policies()?;
            Ok(true)
        } else {
            Ok(cleaned_legacy)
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
                paths.push(firefox_nmh_path(&self.config.root_dir, &nmh_filename));
            } else if self.config.chromium_extension_id.is_some() {
                paths.push(chromium_nmh_path(&self.config.root_dir, browser, &nmh_filename));
            }
        }
        paths
    }

    fn shutdown_preserving_files(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.active.store(false, Ordering::Release);
        Ok(())
    }
}

fn chromium_plist_filename(browser: BrowserKind) -> &'static str {
    match browser {
        BrowserKind::Chrome => "com.google.Chrome.plist",
        BrowserKind::Chromium => "org.chromium.Chromium.plist",
        BrowserKind::Brave => "com.brave.Browser.plist",
        BrowserKind::Edge => "com.microsoft.Edge.plist",
        BrowserKind::Vivaldi => "com.vivaldi.Vivaldi.plist",
        BrowserKind::Firefox => "org.mozilla.firefox.plist",
    }
}

fn chromium_plist_path(root_dir: &Path, browser: BrowserKind) -> PathBuf {
    root_dir.join("Library/Managed Preferences").join(chromium_plist_filename(browser))
}

fn chromium_nmh_dir(browser: BrowserKind) -> &'static str {
    match browser {
        BrowserKind::Chrome => "Library/Google/Chrome/NativeMessagingHosts",
        BrowserKind::Chromium => "Library/Application Support/Chromium/NativeMessagingHosts",
        BrowserKind::Brave => "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        BrowserKind::Edge => "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
        BrowserKind::Vivaldi => "Library/Application Support/Vivaldi/NativeMessagingHosts",
        BrowserKind::Firefox => "Library/Application Support/Mozilla/NativeMessagingHosts",
    }
}

fn chromium_nmh_path(root_dir: &Path, browser: BrowserKind, nmh_filename: &str) -> PathBuf {
    root_dir.join(chromium_nmh_dir(browser)).join(nmh_filename)
}

fn firefox_policies_json_path(root_dir: &Path) -> PathBuf {
    root_dir.join("Applications/Firefox.app/Contents/Resources/distribution/policies.json")
}

fn firefox_plist_path(root_dir: &Path) -> PathBuf {
    root_dir.join("Library/Preferences/org.mozilla.firefox.plist")
}

fn firefox_nmh_path(root_dir: &Path, nmh_filename: &str) -> PathBuf {
    root_dir.join("Library/Application Support/Mozilla/NativeMessagingHosts").join(nmh_filename)
}

fn is_browser_present(root_dir: &Path, browser: BrowserKind) -> bool {
    let paths: &[&str] = match browser {
        BrowserKind::Chrome => &["Applications/Google Chrome.app", "Library/Google/Chrome"],
        BrowserKind::Chromium => &["Applications/Chromium.app", "Library/Application Support/Chromium"],
        BrowserKind::Brave => {
            &["Applications/Brave Browser.app", "Library/Application Support/BraveSoftware/Brave-Browser"]
        }
        BrowserKind::Edge => &["Applications/Microsoft Edge.app", "Library/Application Support/Microsoft Edge"],
        BrowserKind::Vivaldi => &["Applications/Vivaldi.app", "Library/Application Support/Vivaldi"],
        BrowserKind::Firefox => {
            &["Applications/Firefox.app", "Library/Application Support/Firefox", "Library/Application Support/Mozilla"]
        }
    };

    paths.iter().any(|subpath| root_dir.join(subpath).exists())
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

fn json_file_matches(path: &Path, expected: &Value) -> bool {
    let Ok(contents) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&contents) else {
        return false;
    };
    &parsed == expected
}

fn remove_file_if_exists(path: &Path) -> Result<bool, PlatformError> {
    crate::tamper::clear_immutable_best_effort(path);
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

fn write_json_atomically(path: &Path, value: &Value) -> Result<(), PlatformError> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| PlatformError::Io(std::io::Error::other(format!("JSON serialization failed: {err}"))))?;
    bytes.push(b'\n');
    write_bytes_atomically(path, &bytes)
}

fn write_bytes_atomically(path: &Path, bytes: &[u8]) -> Result<(), PlatformError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temp.as_file().set_permissions(fs::Permissions::from_mode(0o644))?;
    }

    crate::tamper::clear_immutable_best_effort(path);
    temp.persist(path).map_err(|err| PlatformError::Io(err.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn test_config(root: &Path) -> MacosBrowserPolicyConfig {
        MacosBrowserPolicyConfig {
            root_dir: root.to_path_buf(),
            manage_all_targets: true,
            ..MacosBrowserPolicyConfig::default()
        }
    }

    #[test]
    fn xml_escape_escapes_all_xml_special_characters() {
        assert_eq!(xml_escape("a&b<c>d\"e'f"), "a&amp;b&lt;c&gt;d&quot;e&apos;f");
        assert_eq!(xml_escape("plain-id_123"), "plain-id_123");
    }

    #[test]
    fn apply_installs_nmh_only_without_writing_chromium_plists_and_cleans_legacy() {
        let dir = TempDir::new().expect("tempdir");
        let chrome_plist_path = dir.path().join("Library/Managed Preferences/com.google.Chrome.plist");
        let brave_plist_path = dir.path().join("Library/Managed Preferences/com.brave.Browser.plist");
        fs::create_dir_all(chrome_plist_path.parent().expect("parent")).expect("mkdir");
        fs::write(&chrome_plist_path, "<plist/>").expect("seed legacy chrome plist");
        fs::write(&brave_plist_path, "<plist/>").expect("seed legacy brave plist");

        let mut config = test_config(dir.path());
        config.chromium_extension_id = Some("ext&<id>\"'".to_owned());

        let enforcer = MacosBrowserPolicyEnforcer::new(config);
        enforcer.apply(true).expect("apply");

        let status = enforcer.status();
        assert!(status.active);
        assert_eq!(status.managed_browsers, ALL_BROWSERS.to_vec());

        // Legacy Chromium managed plists are removed and not recreated.
        assert!(!chrome_plist_path.exists());
        assert!(!brave_plist_path.exists());
        assert!(!dir.path().join("Library/Managed Preferences/org.chromium.Chromium.plist").exists());
        assert!(!dir.path().join("Library/Managed Preferences/com.microsoft.Edge.plist").exists());
        assert!(!dir.path().join("Library/Managed Preferences/com.vivaldi.Vivaldi.plist").exists());

        let brave_nmh_path = dir
            .path()
            .join("Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.bastion.nmh.json");
        let brave_nmh: Value =
            serde_json::from_str(&fs::read_to_string(&brave_nmh_path).expect("read nmh")).expect("parse nmh");
        assert_eq!(brave_nmh["path"], json!(DEFAULT_NMH_BINARY_PATH));
        assert_eq!(brave_nmh["allowed_origins"], json!(["chrome-extension://ext&<id>\"'/"]));

        let edge_nmh_path =
            dir.path().join("Library/Application Support/Microsoft Edge/NativeMessagingHosts/com.bastion.nmh.json");
        assert!(edge_nmh_path.exists());
        let vivaldi_nmh_path =
            dir.path().join("Library/Application Support/Vivaldi/NativeMessagingHosts/com.bastion.nmh.json");
        assert!(vivaldi_nmh_path.exists());

        // Re-appear a legacy plist and verify shutdown cleans it while preserving NMH manifests.
        fs::write(&chrome_plist_path, "<plist/>").expect("re-seed legacy chrome plist");
        enforcer.shutdown().expect("shutdown");
        assert!(!enforcer.status().active);
        assert!(!chrome_plist_path.exists());
        assert!(brave_nmh_path.exists());
    }

    #[test]
    fn apply_cleans_legacy_firefox_policies_preserving_unrelated_entries() {
        let dir = TempDir::new().expect("tempdir");
        let policies_path = dir.path().join("Applications/Firefox.app/Contents/Resources/distribution/policies.json");
        fs::create_dir_all(policies_path.parent().expect("parent")).expect("mkdir");
        fs::write(
            &policies_path,
            serde_json::to_string_pretty(&json!({
                "_admin_note": "keep me",
                "policies": {
                    "DisableTelemetry": true,
                    "DNSOverHTTPS": { "Enabled": false, "Locked": true },
                    "BlockAboutAddons": true,
                    "ExtensionSettings": {
                        "ublock0@rayhill.net": { "installation_mode": "force_installed" },
                        DEFAULT_FIREFOX_EXTENSION_ID: { "private_browsing": true }
                    }
                }
            }))
            .expect("serialize"),
        )
        .expect("seed");

        let ff_plist_path = dir.path().join("Library/Preferences/org.mozilla.firefox.plist");
        fs::create_dir_all(ff_plist_path.parent().expect("parent")).expect("mkdir");
        fs::write(&ff_plist_path, "<plist/>").expect("seed legacy ff plist");

        let enforcer = MacosBrowserPolicyEnforcer::new(test_config(dir.path()));
        enforcer.apply(true).expect("apply");

        assert!(!ff_plist_path.exists());
        let cleaned: Value = serde_json::from_str(&fs::read_to_string(&policies_path).expect("read")).expect("parse");
        assert_eq!(
            cleaned,
            json!({
                "_admin_note": "keep me",
                "policies": {
                    "DisableTelemetry": true,
                    "ExtensionSettings": {
                        "ublock0@rayhill.net": { "installation_mode": "force_installed" }
                    }
                }
            })
        );

        let ff_nmh_path =
            dir.path().join("Library/Application Support/Mozilla/NativeMessagingHosts/com.bastion.nmh.json");
        assert!(ff_nmh_path.exists());

        enforcer.apply(false).expect("unapply");
        assert!(ff_nmh_path.exists());
    }

    #[test]
    fn target_auto_detection_and_repair_and_shutdown_preserving_files() {
        let dir = TempDir::new().expect("tempdir");
        fs::create_dir_all(dir.path().join("Applications/Google Chrome.app")).expect("mkdir chrome");
        fs::create_dir_all(dir.path().join("Applications/Firefox.app")).expect("mkdir firefox");

        let config = MacosBrowserPolicyConfig {
            root_dir: dir.path().to_path_buf(),
            manage_all_targets: false,
            ..MacosBrowserPolicyConfig::default()
        };
        let enforcer = MacosBrowserPolicyEnforcer::new(config);
        assert_eq!(enforcer.managed_paths(), Vec::<PathBuf>::new());

        enforcer.apply(true).expect("apply");
        assert_eq!(enforcer.status().managed_browsers, vec![BrowserKind::Chrome, BrowserKind::Firefox]);

        let chrome_nmh = dir.path().join("Library/Google/Chrome/NativeMessagingHosts/com.bastion.nmh.json");
        let ff_nmh = dir.path().join("Library/Application Support/Mozilla/NativeMessagingHosts/com.bastion.nmh.json");
        assert_eq!(enforcer.managed_paths(), vec![chrome_nmh.clone(), ff_nmh.clone()]);
        assert!(!enforcer.repair(false).expect("repair disabled"));
        assert!(!enforcer.repair(true).expect("repair intact"));

        // Tamper Chrome NMH manifest -> repair restores it.
        fs::write(&chrome_nmh, "{}").expect("tamper chrome nmh");
        assert!(enforcer.repair(true).expect("repair tampered chrome nmh"));
        assert!(!enforcer.repair(true).expect("intact after repair"));

        // Remove Firefox NMH manifest -> repair restores it.
        fs::remove_file(&ff_nmh).expect("remove ff nmh");
        assert!(enforcer.repair(true).expect("repair missing ff nmh"));
        assert!(ff_nmh.exists());

        // Re-appear legacy Chrome plist -> repair removes it.
        let chrome_plist = dir.path().join("Library/Managed Preferences/com.google.Chrome.plist");
        fs::create_dir_all(chrome_plist.parent().expect("parent")).expect("mkdir");
        fs::write(&chrome_plist, "<plist/>").expect("re-seed legacy plist");
        assert!(enforcer.repair(true).expect("repair cleans legacy plist"));
        assert!(!chrome_plist.exists());

        enforcer.shutdown_preserving_files().expect("shutdown preserving files");
        assert!(!enforcer.status().active);
        assert_eq!(enforcer.managed_paths(), Vec::<PathBuf>::new());
        assert!(chrome_nmh.exists());
        assert!(ff_nmh.exists());
    }

    #[test]
    fn firefox_invalid_existing_policies_json_returns_error_without_clobbering() {
        let dir = TempDir::new().expect("tempdir");
        let policies_path = dir.path().join("Applications/Firefox.app/Contents/Resources/distribution/policies.json");
        fs::create_dir_all(policies_path.parent().expect("parent")).expect("mkdir");
        fs::write(&policies_path, "{ not valid json").expect("write invalid");

        let enforcer = MacosBrowserPolicyEnforcer::new(test_config(dir.path()));
        let err = enforcer.apply(true).expect_err("must reject invalid JSON");
        assert!(matches!(err, PlatformError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidData));
        assert_eq!(fs::read_to_string(&policies_path).expect("read preserved"), "{ not valid json");
    }

    #[test]
    fn legacy_firefox_policy_file_removed_when_policies_become_empty() {
        let dir = TempDir::new().expect("tempdir");
        let policies_path = dir.path().join("Applications/Firefox.app/Contents/Resources/distribution/policies.json");
        fs::create_dir_all(policies_path.parent().expect("parent")).expect("mkdir");
        fs::write(
            &policies_path,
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

        let enforcer = MacosBrowserPolicyEnforcer::new(test_config(dir.path()));
        enforcer.apply(true).expect("apply");
        assert!(!policies_path.exists());

        // Also works on apply(false).
        fs::write(
            &policies_path,
            serde_json::to_string_pretty(&json!({
                "policies": { "BlockAboutAddons": true }
            }))
            .expect("serialize"),
        )
        .expect("re-seed legacy firefox policy");
        enforcer.apply(false).expect("unapply");
        assert!(!policies_path.exists());
    }
}
