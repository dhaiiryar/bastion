//! Windows registry browser policy and Native Messaging Host enforcement.

use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use bastion_platform::{BrowserKind, BrowserPolicyEnforcer, BrowserPolicyStatus, PlatformError};
use serde_json::{Value, json};

use crate::cmd_util::{run_command_output, run_command_stdout};

/// Default Native Messaging Host name shared across Chromium and Firefox manifests.
pub const DEFAULT_NMH_HOST_NAME: &str = "com.bastion.nmh";
/// Default path to the Bastion Native Messaging Host binary on Windows.
pub const DEFAULT_NMH_BINARY_PATH: &str = r"C:\Program Files\Bastion\bastion-nmh.exe";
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

/// Typed Windows Registry value managed by [`RegistryRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryValue {
    Dword(u32),
    Sz(String),
    MultiSz(Vec<String>),
}

/// Abstraction over Windows Registry (`reg.exe`) operations for cross-platform unit testing.
pub trait RegistryRunner: Send + Sync + fmt::Debug {
    /// Verifies that Windows Registry tooling (`reg.exe`) is available.
    fn check_available(&self) -> Result<(), PlatformError>;

    /// Returns whether the registry key `key` exists.
    fn key_exists(&self, key: &str) -> Result<bool, PlatformError>;

    /// Creates or updates registry value `name` (`None` = `(Default)`) under `key`.
    fn set_value(&self, key: &str, name: Option<&str>, value: &RegistryValue) -> Result<(), PlatformError>;

    /// Reads registry value `name` (`None` = `(Default)`) under `key`, returning `None` if absent.
    fn get_value(&self, key: &str, name: Option<&str>) -> Result<Option<RegistryValue>, PlatformError>;

    /// Deletes registry value `name` (`None` = `(Default)`) under `key` if present.
    fn delete_value(&self, key: &str, name: Option<&str>) -> Result<(), PlatformError>;

    /// Deletes registry key `key` and its subkeys recursively if present.
    fn delete_key(&self, key: &str) -> Result<(), PlatformError>;
}

/// Default [`RegistryRunner`] invoking `reg.exe`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRegistryRunner;

impl RegistryRunner for SystemRegistryRunner {
    fn check_available(&self) -> Result<(), PlatformError> {
        run_command_stdout("reg", &["/?"]).map(|_| ())
    }

    fn key_exists(&self, key: &str) -> Result<bool, PlatformError> {
        let output = run_command_output("reg", &["query", key])?;
        Ok(output.status.success())
    }

    fn set_value(&self, key: &str, name: Option<&str>, value: &RegistryValue) -> Result<(), PlatformError> {
        let (reg_type, data) = match value {
            RegistryValue::Dword(v) => ("REG_DWORD", v.to_string()),
            RegistryValue::Sz(s) => ("REG_SZ", s.clone()),
            RegistryValue::MultiSz(items) => ("REG_MULTI_SZ", items.join(r"\0")),
        };

        let mut args = vec!["add", key];
        if let Some(val_name) = name {
            args.push("/v");
            args.push(val_name);
        } else {
            args.push("/ve");
        }
        args.extend(["/t", reg_type, "/d", &data, "/f"]);
        run_command_stdout("reg", &args).map(|_| ())
    }

    fn get_value(&self, key: &str, name: Option<&str>) -> Result<Option<RegistryValue>, PlatformError> {
        let mut args = vec!["query", key];
        if let Some(val_name) = name {
            args.push("/v");
            args.push(val_name);
        } else {
            args.push("/ve");
        }

        let output = run_command_output("reg", &args)?;
        if !output.status.success() {
            return Ok(None);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(parse_reg_query_value(&stdout, name))
    }

    fn delete_value(&self, key: &str, name: Option<&str>) -> Result<(), PlatformError> {
        let mut args = vec!["delete", key];
        if let Some(val_name) = name {
            args.push("/v");
            args.push(val_name);
        } else {
            args.push("/ve");
        }
        args.push("/f");

        let output = run_command_output("reg", &args)?;
        if output.status.success() || is_reg_not_found(&output.stderr) {
            return Ok(());
        }
        Err(PlatformError::CommandFailed {
            command: format!("reg {}", args.join(" ")),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }

    fn delete_key(&self, key: &str) -> Result<(), PlatformError> {
        let args = ["delete", key, "/f"];
        let output = run_command_output("reg", &args)?;
        if output.status.success() || is_reg_not_found(&output.stderr) {
            return Ok(());
        }
        Err(PlatformError::CommandFailed {
            command: format!("reg {}", args.join(" ")),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

fn is_reg_not_found(stderr: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    lower.contains("unable to find") || lower.contains("does not exist")
}

/// Parses a single `reg query <key> /v <name>` output line into a [`RegistryValue`].
pub fn parse_reg_query_value(stdout: &str, name: Option<&str>) -> Option<RegistryValue> {
    let expected_name = name.unwrap_or("(Default)");
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("HKEY_") || trimmed.starts_with("HKLM") {
            continue;
        }
        for reg_type in ["REG_DWORD", "REG_MULTI_SZ", "REG_SZ"] {
            if let Some(pos) = trimmed.find(reg_type) {
                let lhs = &trimmed[..pos];
                let rhs = &trimmed[pos + reg_type.len()..];
                if !lhs.ends_with(char::is_whitespace) || (!rhs.is_empty() && !rhs.starts_with(char::is_whitespace)) {
                    continue;
                }
                if lhs.trim() != expected_name {
                    continue;
                }
                let raw_val = rhs.trim();
                return match reg_type {
                    "REG_DWORD" => {
                        let parsed =
                            if let Some(hex) = raw_val.strip_prefix("0x").or_else(|| raw_val.strip_prefix("0X")) {
                                u32::from_str_radix(hex, 16).ok()?
                            } else {
                                raw_val.parse::<u32>().ok()?
                            };
                        Some(RegistryValue::Dword(parsed))
                    }
                    "REG_SZ" => Some(RegistryValue::Sz(raw_val.to_owned())),
                    "REG_MULTI_SZ" => {
                        let items = if raw_val.is_empty() {
                            Vec::new()
                        } else {
                            raw_val.split(r"\0").map(ToOwned::to_owned).collect()
                        };
                        Some(RegistryValue::MultiSz(items))
                    }
                    _ => None,
                };
            }
        }
    }
    None
}

/// Configuration for [`WindowsBrowserPolicyEnforcer`].
#[derive(Debug, Clone)]
pub struct WindowsBrowserPolicyConfig {
    /// Directory root under which NMH JSON manifests are written.
    pub root_dir: PathBuf,
    /// Native Messaging Host identifier (`<nmh_host_name>.json`).
    pub nmh_host_name: String,
    /// Path to the Native Messaging Host executable recorded in NMH manifests.
    pub nmh_binary_path: PathBuf,
    /// Chromium extension ID to allow in NMH manifests and Chromium policies.
    pub chromium_extension_id: Option<String>,
    /// Optional CRX update URL used to force-install the Chromium extension.
    pub chromium_update_url: Option<String>,
    /// Firefox extension ID to allow in Mozilla NMH manifests and Firefox policies.
    pub firefox_extension_id: String,
    /// Optional XPI install URL used to force-install the Firefox extension.
    pub firefox_install_url: Option<String>,
    /// When `true`, manage policies for all 6 browsers regardless of registry installation detection.
    pub manage_all_targets: bool,
}

impl Default for WindowsBrowserPolicyConfig {
    fn default() -> Self {
        Self {
            root_dir: PathBuf::from(r"C:\ProgramData\Bastion"),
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

/// Windows [`BrowserPolicyEnforcer`] managing HKLM policy keys and Native Messaging Host manifests.
#[derive(Debug)]
pub struct WindowsBrowserPolicyEnforcer<R: RegistryRunner = SystemRegistryRunner> {
    config: WindowsBrowserPolicyConfig,
    runner: R,
    op_lock: Mutex<()>,
    active: AtomicBool,
    managed_browsers: Mutex<Vec<BrowserKind>>,
}

impl WindowsBrowserPolicyEnforcer<SystemRegistryRunner> {
    /// Creates an enforcer backed by [`SystemRegistryRunner`].
    pub fn new(config: WindowsBrowserPolicyConfig) -> Self {
        Self::with_runner(config, SystemRegistryRunner)
    }

    /// Creates an enforcer with default Windows paths and [`SystemRegistryRunner`].
    pub fn system() -> Self {
        Self::new(WindowsBrowserPolicyConfig::default())
    }
}

impl Default for WindowsBrowserPolicyEnforcer<SystemRegistryRunner> {
    fn default() -> Self {
        Self::system()
    }
}

impl<R: RegistryRunner> WindowsBrowserPolicyEnforcer<R> {
    /// Creates an enforcer backed by a custom [`RegistryRunner`].
    pub fn with_runner(config: WindowsBrowserPolicyConfig, runner: R) -> Self {
        Self {
            config,
            runner,
            op_lock: Mutex::new(()),
            active: AtomicBool::new(false),
            managed_browsers: Mutex::new(Vec::new()),
        }
    }

    fn resolve_targets(&self) -> Result<Vec<BrowserKind>, PlatformError> {
        if self.config.manage_all_targets {
            return Ok(ALL_BROWSERS.to_vec());
        }
        let mut detected = Vec::new();
        for &browser in &ALL_BROWSERS {
            let keys = browser_detection_keys(browser);
            let mut found = false;
            for key in keys {
                if self.runner.key_exists(key)? {
                    found = true;
                    break;
                }
            }
            if found {
                detected.push(browser);
            }
        }
        Ok(detected)
    }

    fn nmh_manifest_path(&self, browser: BrowserKind) -> PathBuf {
        self.config
            .root_dir
            .join("NativeMessagingHosts")
            .join(browser.to_string())
            .join(format!("{}.json", self.config.nmh_host_name))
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

    fn expected_chromium_extension_settings(&self) -> Option<String> {
        let ext_id = self.config.chromium_extension_id.as_deref()?;
        let entry = match self.config.chromium_update_url.as_deref() {
            Some(update_url) => json!({
                ext_id: {
                    "installation_mode": "force_installed",
                    "update_url": update_url,
                }
            }),
            None => json!({
                ext_id: {
                    "installation_mode": "normal_installed",
                }
            }),
        };
        serde_json::to_string(&entry).ok()
    }

    fn expected_firefox_extension_settings(&self) -> Vec<String> {
        let entry = match self.config.firefox_install_url.as_deref() {
            Some(url) => json!({
                self.config.firefox_extension_id.clone(): {
                    "installation_mode": "force_installed",
                    "install_url": url,
                    "private_browsing": true,
                }
            }),
            None => json!({
                self.config.firefox_extension_id.clone(): {
                    "private_browsing": true,
                }
            }),
        };
        let rendered = serde_json::to_string_pretty(&entry).unwrap_or_else(|_| "{}".to_owned());
        rendered.lines().map(ToOwned::to_owned).collect()
    }

    fn install_policies(&self) -> Result<(), PlatformError> {
        let targets = self.resolve_targets()?;

        for &browser in &targets {
            let nmh_path = self.nmh_manifest_path(browser);
            let nmh_reg_key = format!(r"{}\{}", nmh_registry_base(browser), self.config.nmh_host_name);

            if browser == BrowserKind::Firefox {
                write_json_atomically(&nmh_path, &self.render_firefox_nmh())?;
                self.runner.set_value(
                    &nmh_reg_key,
                    None,
                    &RegistryValue::Sz(nmh_path.to_string_lossy().into_owned()),
                )?;
                self.install_firefox_registry_policies()?;
            } else {
                if let Some(nmh_value) = self.render_chromium_nmh() {
                    write_json_atomically(&nmh_path, &nmh_value)?;
                    self.runner.set_value(
                        &nmh_reg_key,
                        None,
                        &RegistryValue::Sz(nmh_path.to_string_lossy().into_owned()),
                    )?;
                }
                self.install_chromium_registry_policies(browser)?;
            }
        }

        *self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner) = targets;
        self.active.store(true, Ordering::Release);
        Ok(())
    }

    fn install_chromium_registry_policies(&self, browser: BrowserKind) -> Result<(), PlatformError> {
        let base_key = policy_registry_base(browser);
        self.runner.set_value(base_key, Some("DnsOverHttpsMode"), &RegistryValue::Sz("off".to_owned()))?;
        self.runner.set_value(base_key, Some("IncognitoModeAvailability"), &RegistryValue::Dword(1))?;

        let url_blocklist_key = format!(r"{base_key}\URLBlocklist");
        self.runner.set_value(&url_blocklist_key, Some("1"), &RegistryValue::Sz("chrome://extensions".to_owned()))?;

        let forcelist_key = format!(r"{base_key}\ExtensionInstallForcelist");
        if let (Some(ext_id), Some(update_url)) =
            (self.config.chromium_extension_id.as_deref(), self.config.chromium_update_url.as_deref())
        {
            self.runner.set_value(&forcelist_key, Some("1"), &RegistryValue::Sz(format!("{ext_id};{update_url}")))?;
        } else {
            self.runner.delete_key(&forcelist_key)?;
        }

        if let Some(ext_settings) = self.expected_chromium_extension_settings() {
            self.runner.set_value(base_key, Some("ExtensionSettings"), &RegistryValue::Sz(ext_settings))?;
        } else {
            self.runner.delete_value(base_key, Some("ExtensionSettings"))?;
        }

        Ok(())
    }

    fn install_firefox_registry_policies(&self) -> Result<(), PlatformError> {
        let base_key = policy_registry_base(BrowserKind::Firefox);
        let doh_key = format!(r"{base_key}\DNSOverHTTPS");
        self.runner.set_value(&doh_key, Some("Enabled"), &RegistryValue::Dword(0))?;
        self.runner.set_value(&doh_key, Some("Locked"), &RegistryValue::Dword(1))?;
        self.runner.set_value(base_key, Some("BlockAboutAddons"), &RegistryValue::Dword(1))?;
        self.runner.set_value(
            base_key,
            Some("ExtensionSettings"),
            &RegistryValue::MultiSz(self.expected_firefox_extension_settings()),
        )?;
        Ok(())
    }

    fn remove_policies(&self) -> Result<(), PlatformError> {
        for browser in ALL_BROWSERS {
            let base_key = policy_registry_base(browser);
            if browser == BrowserKind::Firefox {
                self.runner.delete_key(&format!(r"{base_key}\DNSOverHTTPS"))?;
                self.runner.delete_value(base_key, Some("BlockAboutAddons"))?;
                self.runner.delete_value(base_key, Some("ExtensionSettings"))?;
            } else {
                self.runner.delete_value(base_key, Some("DnsOverHttpsMode"))?;
                self.runner.delete_value(base_key, Some("IncognitoModeAvailability"))?;
                self.runner.delete_value(base_key, Some("ExtensionSettings"))?;
                self.runner.delete_key(&format!(r"{base_key}\URLBlocklist"))?;
                self.runner.delete_key(&format!(r"{base_key}\ExtensionInstallForcelist"))?;
            }
        }

        self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.active.store(false, Ordering::Release);
        Ok(())
    }

    fn browser_needs_repair(&self, browser: BrowserKind) -> Result<bool, PlatformError> {
        let nmh_path = self.nmh_manifest_path(browser);
        let nmh_reg_key = format!(r"{}\{}", nmh_registry_base(browser), self.config.nmh_host_name);
        let expected_nmh_reg = RegistryValue::Sz(nmh_path.to_string_lossy().into_owned());

        if browser == BrowserKind::Firefox {
            if !json_file_matches(&nmh_path, &self.render_firefox_nmh()) {
                return Ok(true);
            }
            if self.runner.get_value(&nmh_reg_key, None)? != Some(expected_nmh_reg) {
                return Ok(true);
            }
            let base_key = policy_registry_base(BrowserKind::Firefox);
            let doh_key = format!(r"{base_key}\DNSOverHTTPS");
            if self.runner.get_value(&doh_key, Some("Enabled"))? != Some(RegistryValue::Dword(0))
                || self.runner.get_value(&doh_key, Some("Locked"))? != Some(RegistryValue::Dword(1))
                || self.runner.get_value(base_key, Some("BlockAboutAddons"))? != Some(RegistryValue::Dword(1))
                || self.runner.get_value(base_key, Some("ExtensionSettings"))?
                    != Some(RegistryValue::MultiSz(self.expected_firefox_extension_settings()))
            {
                return Ok(true);
            }
            return Ok(false);
        }

        if let Some(expected_nmh) = self.render_chromium_nmh() {
            if !json_file_matches(&nmh_path, &expected_nmh) {
                return Ok(true);
            }
            if self.runner.get_value(&nmh_reg_key, None)? != Some(expected_nmh_reg) {
                return Ok(true);
            }
        }

        let base_key = policy_registry_base(browser);
        if self.runner.get_value(base_key, Some("DnsOverHttpsMode"))? != Some(RegistryValue::Sz("off".to_owned()))
            || self.runner.get_value(base_key, Some("IncognitoModeAvailability"))? != Some(RegistryValue::Dword(1))
            || self.runner.get_value(&format!(r"{base_key}\URLBlocklist"), Some("1"))?
                != Some(RegistryValue::Sz("chrome://extensions".to_owned()))
        {
            return Ok(true);
        }

        if let (Some(ext_id), Some(update_url)) =
            (self.config.chromium_extension_id.as_deref(), self.config.chromium_update_url.as_deref())
            && self.runner.get_value(&format!(r"{base_key}\ExtensionInstallForcelist"), Some("1"))?
                != Some(RegistryValue::Sz(format!("{ext_id};{update_url}")))
        {
            return Ok(true);
        }

        if let Some(expected_settings) = self.expected_chromium_extension_settings()
            && self.runner.get_value(base_key, Some("ExtensionSettings"))? != Some(RegistryValue::Sz(expected_settings))
        {
            return Ok(true);
        }

        Ok(false)
    }
}

impl<R: RegistryRunner> BrowserPolicyEnforcer for WindowsBrowserPolicyEnforcer<R> {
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
        BrowserPolicyStatus { active, managed_browsers, detail: Some("Windows HKLM policies + NMH".to_owned()) }
    }

    fn repair(&self, enforce: bool) -> Result<bool, PlatformError> {
        if !enforce {
            return Ok(false);
        }

        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        let targets = self.resolve_targets()?;
        let mut needs_repair = false;
        for browser in targets {
            if self.browser_needs_repair(browser)? {
                needs_repair = true;
                break;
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
        let browsers = self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner);
        browsers.iter().map(|&browser| self.nmh_manifest_path(browser)).collect()
    }

    fn shutdown_preserving_files(&self) -> Result<(), PlatformError> {
        let _guard = self.op_lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.managed_browsers.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.active.store(false, Ordering::Release);
        Ok(())
    }
}

fn policy_registry_base(browser: BrowserKind) -> &'static str {
    match browser {
        BrowserKind::Chrome => r"HKLM\SOFTWARE\Policies\Google\Chrome",
        BrowserKind::Chromium => r"HKLM\SOFTWARE\Policies\Chromium",
        BrowserKind::Brave => r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
        BrowserKind::Edge => r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        BrowserKind::Vivaldi => r"HKLM\SOFTWARE\Policies\Vivaldi",
        BrowserKind::Firefox => r"HKLM\SOFTWARE\Policies\Mozilla\Firefox",
    }
}

fn nmh_registry_base(browser: BrowserKind) -> &'static str {
    match browser {
        BrowserKind::Chrome => r"HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts",
        BrowserKind::Chromium => r"HKLM\SOFTWARE\Chromium\NativeMessagingHosts",
        BrowserKind::Brave => r"HKLM\SOFTWARE\BraveSoftware\Brave\NativeMessagingHosts",
        BrowserKind::Edge => r"HKLM\SOFTWARE\Microsoft\Edge\NativeMessagingHosts",
        BrowserKind::Vivaldi => r"HKLM\SOFTWARE\Vivaldi\NativeMessagingHosts",
        BrowserKind::Firefox => r"HKLM\SOFTWARE\Mozilla\NativeMessagingHosts",
    }
}

fn browser_detection_keys(browser: BrowserKind) -> &'static [&'static str] {
    match browser {
        BrowserKind::Chrome => {
            &[r"HKLM\SOFTWARE\Google\Chrome", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"]
        }
        BrowserKind::Chromium => {
            &[r"HKLM\SOFTWARE\Chromium", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chromium.exe"]
        }
        BrowserKind::Brave => &[
            r"HKLM\SOFTWARE\BraveSoftware\Brave-Browser",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\brave.exe",
        ],
        BrowserKind::Edge => {
            &[r"HKLM\SOFTWARE\Microsoft\Edge", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe"]
        }
        BrowserKind::Vivaldi => {
            &[r"HKLM\SOFTWARE\Vivaldi", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\vivaldi.exe"]
        }
        BrowserKind::Firefox => &[
            r"HKLM\SOFTWARE\Mozilla\Mozilla Firefox",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe",
        ],
    }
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

fn write_json_atomically(path: &Path, value: &Value) -> Result<(), PlatformError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| PlatformError::Io(std::io::Error::other(format!("JSON serialization failed: {err}"))))?;
    bytes.push(b'\n');

    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(&bytes)?;
    temp.flush()?;
    crate::tamper::clear_readonly_best_effort(path);
    temp.persist(path).map_err(|err| PlatformError::Io(err.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    use tempfile::TempDir;

    use super::*;

    #[derive(Debug, Default)]
    struct MockRegistryState {
        keys: BTreeSet<String>,
        values: BTreeMap<(String, String), RegistryValue>,
    }

    #[derive(Debug, Default, Clone)]
    struct MockRegistryRunner {
        state: Arc<Mutex<MockRegistryState>>,
    }

    impl MockRegistryRunner {
        fn add_existing_key(&self, key: &str) {
            self.state.lock().expect("lock").keys.insert(key.to_ascii_lowercase());
        }
    }

    impl RegistryRunner for MockRegistryRunner {
        fn check_available(&self) -> Result<(), PlatformError> {
            Ok(())
        }

        fn key_exists(&self, key: &str) -> Result<bool, PlatformError> {
            let lower = key.to_ascii_lowercase();
            let guard = self.state.lock().expect("lock");
            let prefix = format!(r"{lower}\");
            Ok(guard.keys.contains(&lower) || guard.keys.iter().any(|k| k.starts_with(&prefix)))
        }

        fn set_value(&self, key: &str, name: Option<&str>, value: &RegistryValue) -> Result<(), PlatformError> {
            let lower = key.to_ascii_lowercase();
            let val_name = name.unwrap_or("").to_owned();
            let mut guard = self.state.lock().expect("lock");
            guard.keys.insert(lower.clone());
            guard.values.insert((lower, val_name), value.clone());
            Ok(())
        }

        fn get_value(&self, key: &str, name: Option<&str>) -> Result<Option<RegistryValue>, PlatformError> {
            let lower = key.to_ascii_lowercase();
            let val_name = name.unwrap_or("").to_owned();
            Ok(self.state.lock().expect("lock").values.get(&(lower, val_name)).cloned())
        }

        fn delete_value(&self, key: &str, name: Option<&str>) -> Result<(), PlatformError> {
            let lower = key.to_ascii_lowercase();
            let val_name = name.unwrap_or("").to_owned();
            self.state.lock().expect("lock").values.remove(&(lower, val_name));
            Ok(())
        }

        fn delete_key(&self, key: &str) -> Result<(), PlatformError> {
            let lower = key.to_ascii_lowercase();
            let prefix = format!(r"{lower}\");
            let mut guard = self.state.lock().expect("lock");
            guard.keys.retain(|k| k != &lower && !k.starts_with(&prefix));
            guard.values.retain(|(k, _), _| k != &lower && !k.starts_with(&prefix));
            Ok(())
        }
    }

    fn test_config(root: &Path) -> WindowsBrowserPolicyConfig {
        WindowsBrowserPolicyConfig {
            root_dir: root.to_path_buf(),
            manage_all_targets: true,
            ..WindowsBrowserPolicyConfig::default()
        }
    }

    #[test]
    fn parse_reg_query_value_handles_dword_sz_and_multisz() {
        let dword_out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\r\n    IncognitoModeAvailability    REG_DWORD    0x1\r\n";
        assert_eq!(parse_reg_query_value(dword_out, Some("IncognitoModeAvailability")), Some(RegistryValue::Dword(1)));

        let sz_out =
            "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\r\n    DnsOverHttpsMode    REG_SZ    off\r\n";
        assert_eq!(parse_reg_query_value(sz_out, Some("DnsOverHttpsMode")), Some(RegistryValue::Sz("off".to_owned())));

        let default_out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\com.bastion.nmh\r\n    (Default)    REG_SZ    C:\\ProgramData\\Bastion\\nmh.json\r\n";
        assert_eq!(
            parse_reg_query_value(default_out, None),
            Some(RegistryValue::Sz(r"C:\ProgramData\Bastion\nmh.json".to_owned()))
        );

        let multi_out = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\r\n    ExtensionSettings    REG_MULTI_SZ    line1\\0line2\r\n";
        assert_eq!(
            parse_reg_query_value(multi_out, Some("ExtensionSettings")),
            Some(RegistryValue::MultiSz(vec!["line1".to_owned(), "line2".to_owned()]))
        );
    }

    #[test]
    fn apply_writes_registry_policies_nmh_manifests_and_cleans_up_on_shutdown() {
        let dir = TempDir::new().expect("tempdir");
        let runner = MockRegistryRunner::default();
        let mut config = test_config(dir.path());
        config.chromium_update_url = Some("https://clients2.google.com/service/update2/crx".to_owned());
        config.firefox_install_url = Some("https://addons.mozilla.org/bastion.xpi".to_owned());

        let enforcer = WindowsBrowserPolicyEnforcer::with_runner(config, runner.clone());
        enforcer.apply(true).expect("apply policies");

        let status = enforcer.status();
        assert!(status.active);
        assert_eq!(status.managed_browsers, ALL_BROWSERS.to_vec());
        assert_eq!(enforcer.managed_paths().len(), ALL_BROWSERS.len());

        // Verify Chrome registry policies.
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Google\Chrome", Some("DnsOverHttpsMode")).expect("get"),
            Some(RegistryValue::Sz("off".to_owned()))
        );
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Google\Chrome", Some("IncognitoModeAvailability")).expect("get"),
            Some(RegistryValue::Dword(1))
        );
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Google\Chrome\URLBlocklist", Some("1")).expect("get"),
            Some(RegistryValue::Sz("chrome://extensions".to_owned()))
        );
        assert_eq!(
            runner
                .get_value(r"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", Some("1"))
                .expect("get"),
            Some(RegistryValue::Sz(format!(
                "{DEFAULT_CHROMIUM_EXTENSION_ID};https://clients2.google.com/service/update2/crx"
            )))
        );

        // Verify NMH manifest on disk and its registry pointer.
        let chrome_nmh = dir.path().join("NativeMessagingHosts/chrome/com.bastion.nmh.json");
        assert!(chrome_nmh.exists());
        let nmh_json: Value = serde_json::from_str(&fs::read_to_string(&chrome_nmh).expect("read nmh")).expect("json");
        assert_eq!(nmh_json["name"], DEFAULT_NMH_HOST_NAME);
        assert_eq!(
            runner
                .get_value(r"HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.bastion.nmh", None)
                .expect("get nmh reg"),
            Some(RegistryValue::Sz(chrome_nmh.to_string_lossy().into_owned()))
        );

        // Verify Firefox registry policies.
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", Some("Enabled")).expect("get"),
            Some(RegistryValue::Dword(0))
        );
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", Some("Locked")).expect("get"),
            Some(RegistryValue::Dword(1))
        );
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Mozilla\Firefox", Some("BlockAboutAddons")).expect("get"),
            Some(RegistryValue::Dword(1))
        );
        assert!(matches!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Mozilla\Firefox", Some("ExtensionSettings")).expect("get"),
            Some(RegistryValue::MultiSz(_))
        ));

        // Shutdown removes policy keys/values while preserving NMH manifests.
        enforcer.shutdown().expect("shutdown");
        assert!(!enforcer.status().active);
        assert_eq!(enforcer.managed_paths(), Vec::<PathBuf>::new());
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Google\Chrome", Some("DnsOverHttpsMode")).expect("get"),
            None
        );
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Mozilla\Firefox", Some("BlockAboutAddons")).expect("get"),
            None
        );
        assert!(chrome_nmh.exists());
    }

    #[test]
    fn target_detection_and_repair_and_shutdown_preserving_files() {
        let dir = TempDir::new().expect("tempdir");
        let runner = MockRegistryRunner::default();
        runner.add_existing_key(r"HKLM\SOFTWARE\Google\Chrome");
        runner.add_existing_key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe");

        let config = WindowsBrowserPolicyConfig {
            root_dir: dir.path().to_path_buf(),
            manage_all_targets: false,
            ..WindowsBrowserPolicyConfig::default()
        };
        let enforcer = WindowsBrowserPolicyEnforcer::with_runner(config, runner.clone());
        enforcer.apply(true).expect("apply detected");
        assert_eq!(enforcer.status().managed_browsers, vec![BrowserKind::Chrome, BrowserKind::Firefox]);

        // Intact policies need no repair.
        assert!(!enforcer.repair(false).expect("repair false"));
        assert!(!enforcer.repair(true).expect("repair intact"));

        // Tamper Chrome DoH registry value -> repair restores it.
        runner
            .set_value(
                r"HKLM\SOFTWARE\Policies\Google\Chrome",
                Some("DnsOverHttpsMode"),
                &RegistryValue::Sz("automatic".to_owned()),
            )
            .expect("tamper");
        assert!(enforcer.repair(true).expect("repair tampered reg"));
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Google\Chrome", Some("DnsOverHttpsMode")).expect("get"),
            Some(RegistryValue::Sz("off".to_owned()))
        );

        // Delete Firefox NMH manifest -> repair restores it.
        let ff_nmh = dir.path().join("NativeMessagingHosts/firefox/com.bastion.nmh.json");
        fs::remove_file(&ff_nmh).expect("delete ff nmh");
        assert!(enforcer.repair(true).expect("repair missing nmh"));
        assert!(ff_nmh.exists());

        // shutdown_preserving_files keeps registry policies and NMH manifests intact.
        enforcer.shutdown_preserving_files().expect("shutdown preserving");
        assert!(!enforcer.status().active);
        assert_eq!(enforcer.managed_paths(), Vec::<PathBuf>::new());
        assert!(ff_nmh.exists());
        assert_eq!(
            runner.get_value(r"HKLM\SOFTWARE\Policies\Google\Chrome", Some("DnsOverHttpsMode")).expect("get"),
            Some(RegistryValue::Sz("off".to_owned()))
        );
    }

    #[test]
    fn write_json_atomically_overwrites_readonly_nmh_manifest() {
        let dir = TempDir::new().expect("tempdir");
        let nmh_path = dir.path().join("NativeMessagingHosts/chrome/com.bastion.nmh.json");
        write_json_atomically(&nmh_path, &json!({"version": 1})).expect("initial write");

        let mut perms = fs::metadata(&nmh_path).expect("metadata").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&nmh_path, perms).expect("set readonly");

        write_json_atomically(&nmh_path, &json!({"version": 2})).expect("overwrite readonly");
        let updated: Value = serde_json::from_str(&fs::read_to_string(&nmh_path).expect("read")).expect("parse");
        assert_eq!(updated, json!({"version": 2}));
    }
}
