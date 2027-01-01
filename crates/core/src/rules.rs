//! Website and application rules, and how they match.
//!
//! Normalisation, applied to both rules and the hosts/URLs checked against them:
//!
//! - Hosts are ASCII-lowercased and trailing dots are stripped (`Example.COM.` is `example.com`).
//!   Internationalised names must be given in punycode (`xn--...`).
//! - `www.` is an alias of the apex.
//!   An exact rule `example.com` also matches `www.example.com`, and a rule written as
//!   `www.example.com` is stored as `example.com`.
//!   No other subdomain is implied by an exact rule.
//! - A wildcard `*.example.com` matches every subdomain at any depth (including `www.`),
//!   but not the apex `example.com`.
//!   This mirrors DNS wildcard semantics; add an exact rule as well to cover both.
//! - A path rule `youtube.com/shorts` matches URLs on that host (exact or wildcard, as above)
//!   whose path equals the prefix or continues it at a `/` boundary.
//!   Paths compare case-insensitively after decoding percent-encoded unreserved characters,
//!   so `/Shorts` and `/%73horts` cannot slip past.
//!   Path rules never block a whole host at the DNS level.
//! - Keywords match case-insensitively as substrings of the host (DNS level) or the whole URL.
//! - App rules: a value starting with `/` or a Windows absolute path (`C:\...`, `C:/...`,
//!   `\\server\share\...`) is an executable path; prefixed rules target
//!   binaries by SHA-256 (`sha256:`), Flatpak (`flatpak:`), Snap (`snap:`),
//!   `AppImage` (`appimage:`), `.desktop` ID (`desktop:`), or Android package name
//!   (`android:`); anything else is a process name (see [`AppRule::matches_identity`]).

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const KEYWORD_PREFIX: &str = "keyword:";
const SHA256_PREFIX: &str = "sha256:";
const FLATPAK_PREFIX: &str = "flatpak:";
const SNAP_PREFIX: &str = "snap:";
const APPIMAGE_PREFIX: &str = "appimage:";
const DESKTOP_PREFIX: &str = "desktop:";
const ANDROID_PREFIX: &str = "android:";
const MAX_HOST_LEN: usize = 253;
const MAX_ANDROID_PACKAGE_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
/// Linux stores at most this many bytes of a process name (`TASK_COMM_LEN - 1`).
const COMM_LEN: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RuleError {
    #[error("rule is empty")]
    Empty,
    #[error(
        "rule `{0}` lists several websites separated by commas, semicolons or spaces; add each website as its own rule"
    )]
    CombinedRules(String),
    #[error("invalid host name `{0}`")]
    InvalidHost(String),
    #[error("invalid wildcard `{0}`: only a leading `*.` is supported")]
    InvalidWildcard(String),
    #[error("invalid path prefix `{0}`: must be a non-root path without `?` or `#`")]
    InvalidPath(String),
    #[error("keyword must not be empty")]
    EmptyKeyword,
    #[error("invalid sha256 digest `{0}`: expected 64 hex characters")]
    InvalidSha256(String),
    #[error("invalid flatpak app id `{0}`: expected reverse-DNS identifier")]
    InvalidFlatpakId(String),
    #[error("invalid snap name `{0}`: expected lowercase alphanumeric name with optional `-`")]
    InvalidSnapName(String),
    #[error("invalid appimage rule `{0}`: expected non-empty path or filename")]
    InvalidAppImage(String),
    #[error("invalid desktop id `{0}`: expected non-empty `.desktop` id without path separators")]
    InvalidDesktopId(String),
    #[error("invalid android package name `{0}`: expected reverse-DNS identifier")]
    InvalidAndroidPackage(String),
}

/// Host part of a website rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Matches the host and its `www.` alias.
    Exact(String),
    /// Stores the suffix without `*.`; matches strict subdomains only.
    Wildcard(String),
}

impl HostPattern {
    fn parse(input: &str) -> Result<Self, RuleError> {
        let host = normalize_host(input);
        if let Some(suffix) = host.strip_prefix("*.") {
            validate_host(suffix)?;
            return Ok(Self::Wildcard(suffix.to_owned()));
        }
        if host.contains('*') {
            return Err(RuleError::InvalidWildcard(input.to_owned()));
        }
        validate_host(&host)?;
        Ok(Self::Exact(strip_www(&host).to_owned()))
    }

    /// `host` must already be normalised.
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(domain) => host == domain || host.strip_prefix("www.") == Some(domain),
            Self::Wildcard(suffix) => is_strict_subdomain(host, suffix),
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(domain) => f.write_str(domain),
            Self::Wildcard(suffix) => write!(f, "*.{suffix}"),
        }
    }
}

/// A website rule.
///
/// Serialised as its pattern string so persisted and transmitted rules are always re-validated.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "String")]
pub enum WebRule {
    Host(HostPattern),
    Path { host: HostPattern, prefix: String },
    Keyword(String),
}

impl WebRule {
    fn parse_rule(input: &str, strict: bool) -> Result<Self, RuleError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(RuleError::Empty);
        }
        if let Some(word) = input.strip_prefix(KEYWORD_PREFIX) {
            if strict && word.contains([',', ';']) {
                return Err(RuleError::CombinedRules(input.to_owned()));
            }
            return Self::keyword(word);
        }
        if strict && (input.contains([',', ';']) || input.bytes().any(|b| b.is_ascii_whitespace())) {
            return Err(RuleError::CombinedRules(input.to_owned()));
        }
        let input = strip_scheme(input);
        match input.find('/') {
            None => Ok(Self::Host(HostPattern::parse(input)?)),
            Some(slash) => {
                let host = HostPattern::parse(&input[..slash])?;
                let raw_path = &input[slash..];
                if raw_path.contains(['?', '#']) {
                    return Err(RuleError::InvalidPath(raw_path.to_owned()));
                }
                let prefix = normalize_path(raw_path);
                let prefix = prefix.trim_end_matches('/');
                if prefix.is_empty() {
                    // `example.com/` is just the host.
                    return Ok(Self::Host(host));
                }
                Ok(Self::Path { host, prefix: prefix.to_owned() })
            }
        }
    }

    /// Builds a keyword rule from a bare word (no `keyword:` prefix needed).
    pub fn keyword(word: &str) -> Result<Self, RuleError> {
        let word = word.trim().to_lowercase();
        if word.is_empty() {
            return Err(RuleError::EmptyKeyword);
        }
        Ok(Self::Keyword(word))
    }

    /// Whether this rule blocks the whole host, as a DNS-level check would see it.
    /// Path rules never match here.
    pub fn matches_domain(&self, host: &str) -> bool {
        let host = normalize_host(host);
        match self {
            Self::Host(pattern) => pattern.matches(&host),
            Self::Path { .. } => false,
            Self::Keyword(word) => host.contains(word.as_str()),
        }
    }

    /// Whether some URL on `host` could match this rule.
    /// Used by allowlist mode, where a host must stay resolvable if any of its paths is allowed.
    pub fn touches_domain(&self, host: &str) -> bool {
        match self {
            Self::Path { host: pattern, .. } => pattern.matches(&normalize_host(host)),
            _ => self.matches_domain(host),
        }
    }

    pub fn matches_url(&self, url: &str) -> bool {
        if let Self::Keyword(word) = self {
            return url.to_lowercase().contains(word.as_str());
        }
        let Some(parsed) = ParsedUrl::parse(url) else {
            return false;
        };
        match self {
            Self::Host(pattern) => pattern.matches(&parsed.host),
            Self::Path { host, prefix } => host.matches(&parsed.host) && path_has_prefix(&parsed.path, prefix),
            Self::Keyword(_) => unreachable!("handled above"),
        }
    }
}

impl FromStr for WebRule {
    type Err = RuleError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse_rule(input, true)
    }
}

impl<'de> Deserialize<'de> for WebRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match Self::parse_rule(&raw, true) {
            Ok(rule) => Ok(rule),
            // Stored blocks created before combined site lists were rejected still load.
            Err(RuleError::CombinedRules(_)) => Self::parse_rule(&raw, false).map_err(serde::de::Error::custom),
            Err(err) => Err(serde::de::Error::custom(err)),
        }
    }
}

impl TryFrom<String> for WebRule {
    type Error = RuleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<WebRule> for String {
    fn from(rule: WebRule) -> Self {
        rule.to_string()
    }
}

impl fmt::Display for WebRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(pattern) => write!(f, "{pattern}"),
            Self::Path { host, prefix } => write!(f, "{host}{prefix}"),
            Self::Keyword(word) => write!(f, "{KEYWORD_PREFIX}{word}"),
        }
    }
}

/// Resolved attributes of a process or launch target checked against [`AppRule`]s.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppIdentity<'a> {
    pub exe: Option<&'a Path>,
    pub comm: &'a str,
    pub sha256: Option<&'a str>,
    pub flatpak_id: Option<&'a str>,
    pub snap_name: Option<&'a str>,
    pub appimage_path: Option<&'a Path>,
    pub desktop_id: Option<&'a str>,
    pub android_package: Option<&'a str>,
}

/// An application rule. Serialised as its pattern string, like [`WebRule`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AppRule {
    /// Absolute path of the executable.
    ExePath(String),
    /// Process name as reported by the kernel, or the executable's file name.
    ProcessName(String),
    /// Lowercase 64-character SHA-256 hex digest of the executable (`sha256:<hex>`).
    Sha256(String),
    /// Reverse-DNS Flatpak application ID (`flatpak:<app-id>`).
    Flatpak(String),
    /// Lowercase Snap package name (`snap:<name>`).
    Snap(String),
    /// `AppImage` absolute path or filename/stem (`appimage:<path-or-filename>`).
    AppImage(String),
    /// Freedesktop `.desktop` entry ID (`desktop:<id.desktop>`).
    Desktop(String),
    /// Android application package name (`android:<package-name>`).
    AndroidPackage(String),
}

impl AppRule {
    /// Matches against a full [`AppIdentity`].
    pub fn matches_identity(&self, id: &AppIdentity<'_>) -> bool {
        match self {
            Self::ExePath(rule) => id.exe.is_some_and(|e| matches_exe_path(rule, e)),
            Self::ProcessName(rule) => {
                let truncated_match = id.comm.len() == COMM_LEN
                    && rule.len() >= COMM_LEN
                    && rule.is_char_boundary(COMM_LEN)
                    && rule[..COMM_LEN].eq_ignore_ascii_case(id.comm);
                let exe_name_match = id
                    .exe
                    .and_then(Path::file_name)
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|file| file.eq_ignore_ascii_case(rule));
                id.comm.eq_ignore_ascii_case(rule) || truncated_match || exe_name_match
            }
            Self::Sha256(hex) => id.sha256.is_some_and(|h| h.eq_ignore_ascii_case(hex)),
            Self::Flatpak(app_id) => id.flatpak_id.is_some_and(|f| f == app_id),
            Self::Snap(name) => id.snap_name.is_some_and(|s| s.eq_ignore_ascii_case(name)),
            Self::AppImage(rule) => matches_appimage(rule, id.appimage_path),
            Self::Desktop(rule) => {
                id.desktop_id.is_some_and(|d| strip_desktop_suffix(d).eq_ignore_ascii_case(strip_desktop_suffix(rule)))
            }
            Self::AndroidPackage(pkg) => id.android_package.is_some_and(|p| p == pkg),
        }
    }

    /// Matches if the executable path is equal, or the process name matches.
    ///
    /// A process name rule compares against both `name` (the kernel's `comm`) and the
    /// executable's file name.
    /// Because `comm` is truncated to 15 bytes, a 15-byte `name` also matches any longer
    /// rule it is a prefix of.
    pub fn matches(&self, exe: Option<&Path>, name: &str) -> bool {
        self.matches_identity(&AppIdentity { exe, comm: name, ..AppIdentity::default() })
    }
}

impl FromStr for AppRule {
    type Err = RuleError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let input = input.trim();
        if input.is_empty() {
            return Err(RuleError::Empty);
        }
        if input.starts_with('/') || is_windows_abs_path(input) {
            return Ok(Self::ExePath(input.to_owned()));
        }
        if let Some(rest) = input.strip_prefix(SHA256_PREFIX) {
            return parse_sha256_rule(rest);
        }
        if let Some(rest) = input.strip_prefix(FLATPAK_PREFIX) {
            return parse_flatpak_rule(rest);
        }
        if let Some(rest) = input.strip_prefix(SNAP_PREFIX) {
            return parse_snap_rule(rest);
        }
        if let Some(rest) = input.strip_prefix(APPIMAGE_PREFIX) {
            let value = rest.trim();
            if value.is_empty() {
                return Err(RuleError::InvalidAppImage(value.to_owned()));
            }
            return Ok(Self::AppImage(value.to_owned()));
        }
        if let Some(rest) = input.strip_prefix(DESKTOP_PREFIX) {
            return parse_desktop_rule(rest);
        }
        if let Some(rest) = input.strip_prefix(ANDROID_PREFIX) {
            return parse_android_package_rule(rest);
        }
        Ok(Self::ProcessName(input.to_owned()))
    }
}

impl TryFrom<String> for AppRule {
    type Error = RuleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<AppRule> for String {
    fn from(rule: AppRule) -> Self {
        rule.to_string()
    }
}

impl fmt::Display for AppRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExePath(path) => f.write_str(path),
            Self::ProcessName(name) => f.write_str(name),
            Self::Sha256(hex) => write!(f, "{SHA256_PREFIX}{hex}"),
            Self::Flatpak(id) => write!(f, "{FLATPAK_PREFIX}{id}"),
            Self::Snap(name) => write!(f, "{SNAP_PREFIX}{name}"),
            Self::AppImage(value) => write!(f, "{APPIMAGE_PREFIX}{value}"),
            Self::Desktop(id) => write!(f, "{DESKTOP_PREFIX}{id}"),
            Self::AndroidPackage(pkg) => write!(f, "{ANDROID_PREFIX}{pkg}"),
        }
    }
}

fn is_windows_abs_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let is_drive_abs =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/');
    let is_unc = path
        .strip_prefix(r"\\")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(['\\', '/']) && rest.contains(['\\', '/']));
    is_drive_abs || is_unc
}

fn normalize_windows_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars();
    if path.starts_with(r"\\") {
        out.push_str(r"\\");
        chars.next();
        chars.next();
    }
    for ch in chars {
        let mapped = if ch == '/' { '\\' } else { ch };
        if mapped == '\\' && out.ends_with('\\') {
            continue;
        }
        out.extend(mapped.to_lowercase());
    }
    if out.len() > 3 && out.ends_with('\\') {
        out.pop();
    }
    out
}

fn matches_exe_path(rule: &str, exe: &Path) -> bool {
    if is_windows_abs_path(rule) {
        let Some(exe_str) = exe.to_str() else {
            return false;
        };
        return is_windows_abs_path(exe_str) && normalize_windows_path(exe_str) == normalize_windows_path(rule);
    }
    exe == Path::new(rule)
}

fn parse_sha256_rule(rest: &str) -> Result<AppRule, RuleError> {
    let digest = rest.trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RuleError::InvalidSha256(digest.to_owned()));
    }
    Ok(AppRule::Sha256(digest.to_ascii_lowercase()))
}

fn parse_flatpak_rule(rest: &str) -> Result<AppRule, RuleError> {
    let id = rest.trim();
    let mut segments = 0usize;
    for seg in id.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(RuleError::InvalidFlatpakId(id.to_owned()));
        }
        segments += 1;
    }
    if segments < 2 {
        return Err(RuleError::InvalidFlatpakId(id.to_owned()));
    }
    Ok(AppRule::Flatpak(id.to_owned()))
}

fn parse_snap_rule(rest: &str) -> Result<AppRule, RuleError> {
    let raw = rest.trim();
    let name = raw.to_ascii_lowercase();
    let valid = !name.is_empty()
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid {
        return Err(RuleError::InvalidSnapName(raw.to_owned()));
    }
    Ok(AppRule::Snap(name))
}

fn parse_desktop_rule(rest: &str) -> Result<AppRule, RuleError> {
    let raw = rest.trim();
    if !is_valid_desktop_id_part(raw) {
        return Err(RuleError::InvalidDesktopId(raw.to_owned()));
    }
    let stem = strip_desktop_suffix(raw);
    if !is_valid_desktop_id_part(stem) {
        return Err(RuleError::InvalidDesktopId(raw.to_owned()));
    }
    Ok(AppRule::Desktop(format!("{stem}.desktop")))
}

fn is_valid_desktop_id_part(part: &str) -> bool {
    !part.is_empty() && !part.starts_with(['-', '.']) && !part.contains(['/', '\\', '\0']) && !part.contains("..")
}

fn parse_android_package_rule(rest: &str) -> Result<AppRule, RuleError> {
    let pkg = rest.trim();
    if pkg.len() > MAX_ANDROID_PACKAGE_LEN {
        return Err(RuleError::InvalidAndroidPackage(pkg.to_owned()));
    }
    let mut segments = 0usize;
    for seg in pkg.split('.') {
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return Err(RuleError::InvalidAndroidPackage(pkg.to_owned()));
        };
        if !first.is_ascii_alphabetic() || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(RuleError::InvalidAndroidPackage(pkg.to_owned()));
        }
        segments += 1;
    }
    if segments < 2 {
        return Err(RuleError::InvalidAndroidPackage(pkg.to_owned()));
    }
    Ok(AppRule::AndroidPackage(pkg.to_owned()))
}

fn matches_appimage(rule: &str, appimage_path: Option<&Path>) -> bool {
    let Some(path) = appimage_path else {
        return false;
    };
    if rule.starts_with('/') {
        return path == Path::new(rule);
    }
    let stripped_rule = strip_suffix_ignore_ascii_case(rule, ".appimage");
    let file_name_match = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.eq_ignore_ascii_case(rule)
            || strip_suffix_ignore_ascii_case(n, ".appimage").eq_ignore_ascii_case(stripped_rule)
    });
    let stem_match = path.file_stem().and_then(|s| s.to_str()).is_some_and(|s| s.eq_ignore_ascii_case(stripped_rule));
    file_name_match || stem_match
}

fn strip_desktop_suffix(s: &str) -> &str {
    strip_suffix_ignore_ascii_case(s, ".desktop")
}

fn strip_suffix_ignore_ascii_case<'a>(s: &'a str, suffix: &str) -> &'a str {
    let prefix_len = s.len().saturating_sub(suffix.len());
    if s.len() >= suffix.len() && s.is_char_boundary(prefix_len) && s[prefix_len..].eq_ignore_ascii_case(suffix) {
        &s[..prefix_len]
    } else {
        s
    }
}

/// Lowercases, trims whitespace and strips trailing dots.
pub fn normalize_host(input: &str) -> String {
    input.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Extracts and normalises the host portion of a bare domain or URL string.
pub(crate) fn extract_url_host(input: &str) -> Option<String> {
    ParsedUrl::parse(input).map(|parsed| parsed.host)
}

fn strip_www(host: &str) -> &str {
    match host.strip_prefix("www.") {
        // Keep `www.com` intact: stripping would leave a bare TLD.
        Some(rest) if rest.contains('.') => rest,
        _ => host,
    }
}

fn is_strict_subdomain(host: &str, suffix: &str) -> bool {
    host.len() > suffix.len() + 1 && host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

fn validate_host(host: &str) -> Result<(), RuleError> {
    let invalid = || RuleError::InvalidHost(host.to_owned());
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(invalid());
    }
    for label in host.split('.') {
        let valid_chars = label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if label.is_empty()
            || label.len() > MAX_LABEL_LEN
            || !valid_chars
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn strip_scheme(input: &str) -> &str {
    let Some(sep) = input.find("://") else {
        return input;
    };
    let prefix = &input[..sep];
    // RFC 3986 section 3.1: scheme must precede any path/query/fragment delimiter.
    if prefix.contains(['/', '?', '#']) || !is_valid_scheme(prefix) {
        return input;
    }
    &input[sep + 3..]
}

fn is_valid_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn path_has_prefix(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Lowercases, collapses consecutive slashes, and decodes percent-encoded unreserved
/// characters (RFC 3986 section 2.3), which are equivalent to their literal form.
fn normalize_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(decoded) = path
                .get(i + 1..i + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .filter(|b| b.is_ascii_alphanumeric() || b"-._~".contains(b))
        {
            out.push(char::from(decoded.to_ascii_lowercase()));
            i += 3;
            continue;
        }
        let ch = path[i..].chars().next().expect("index is on a char boundary");
        if ch == '/' && out.ends_with('/') {
            i += 1;
            continue;
        }
        out.extend(ch.to_lowercase());
        i += ch.len_utf8();
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedUrl {
    host: String,
    path: String,
}

impl ParsedUrl {
    /// Minimal, allocation-light URL split; accepts scheme-less input like `example.com/a`.
    fn parse(url: &str) -> Option<Self> {
        let rest = strip_scheme(url.trim());
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = if let Some(v6) = host_port.strip_prefix('[') {
            v6.split_once(']').map(|(h, _)| h)?
        } else {
            match host_port.rsplit_once(':') {
                Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
                _ => host_port,
            }
        };
        let host = normalize_host(host);
        if host.is_empty() {
            return None;
        }
        let after = &rest[authority_end..];
        let path_end = after.find(['?', '#']).unwrap_or(after.len());
        let path = &after[..path_end];
        let path = if path.is_empty() { "/".to_owned() } else { normalize_path(path) };
        Some(Self { host, path })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn web(s: &str) -> WebRule {
        s.parse().unwrap()
    }

    #[test]
    fn parses_rule_kinds() {
        assert_eq!(web("Example.COM."), WebRule::Host(HostPattern::Exact("example.com".into())));
        assert_eq!(web("www.example.com"), WebRule::Host(HostPattern::Exact("example.com".into())));
        assert_eq!(web("www.com"), WebRule::Host(HostPattern::Exact("www.com".into())));
        assert_eq!(web("*.Example.com"), WebRule::Host(HostPattern::Wildcard("example.com".into())));
        assert_eq!(
            web("https://www.YouTube.com/Shorts/"),
            WebRule::Path { host: HostPattern::Exact("youtube.com".into()), prefix: "/shorts".into() }
        );
        assert_eq!(web("example.com/"), WebRule::Host(HostPattern::Exact("example.com".into())));
        assert_eq!(web("keyword: Casino "), WebRule::Keyword("casino".into()));
    }

    #[test]
    fn rejects_invalid_rules() {
        assert_eq!("".parse::<WebRule>(), Err(RuleError::Empty));
        assert!(matches!("exa*mple.com".parse::<WebRule>(), Err(RuleError::InvalidWildcard(_))));
        assert!(matches!("*".parse::<WebRule>(), Err(RuleError::InvalidWildcard(_))));
        assert!(matches!("*.".parse::<WebRule>(), Err(RuleError::InvalidWildcard(_))));
        assert!(matches!("*.-bad.com".parse::<WebRule>(), Err(RuleError::InvalidHost(_))));
        assert!(matches!("a..b".parse::<WebRule>(), Err(RuleError::InvalidHost(_))));
        assert!(matches!("-a.com".parse::<WebRule>(), Err(RuleError::InvalidHost(_))));
        assert!(matches!("exämple.com".parse::<WebRule>(), Err(RuleError::InvalidHost(_))));
        assert!(matches!("a.com/x?y=1".parse::<WebRule>(), Err(RuleError::InvalidPath(_))));
        assert_eq!("keyword:  ".parse::<WebRule>(), Err(RuleError::EmptyKeyword));
        let long = format!("{}.com", "a".repeat(64));
        assert!(matches!(long.parse::<WebRule>(), Err(RuleError::InvalidHost(_))));
    }

    #[test]
    fn rejects_combined_site_lists_and_loads_legacy_saved_rule() {
        let combined = "youtube.com/shorts, *.x.com, reddit.com";
        let err = combined.parse::<WebRule>().unwrap_err();
        assert!(matches!(err, RuleError::CombinedRules(_)));
        assert!(err.to_string().contains("own rule"), "unexpected error: {err}");
        for bad in ["reddit.com, youtube.com", "reddit.com; youtube.com", "youtube.com/shorts *.x.com"] {
            assert!(
                matches!(bad.parse::<WebRule>(), Err(RuleError::CombinedRules(_))),
                "expected combined error for {bad}"
            );
        }

        // Existing saved blocks may still contain the old combined path rule; deserializing keeps them loadable.
        let json = serde_json::to_string(combined).unwrap();
        let legacy: WebRule = serde_json::from_str(&json).unwrap();
        assert_eq!(
            legacy,
            WebRule::Path {
                host: HostPattern::Exact("youtube.com".into()),
                prefix: "/shorts, *.x.com, reddit.com".into(),
            }
        );
    }

    #[test]
    fn display_round_trips() {
        for s in ["example.com", "*.example.com", "youtube.com/shorts", "*.reddit.com/r/all", "keyword:casino"] {
            assert_eq!(web(s).to_string(), s);
            assert_eq!(web(&web(s).to_string()), web(s));
        }
    }

    #[test]
    fn serde_uses_pattern_strings_and_revalidates() {
        let json = serde_json::to_string(&web("*.example.com")).unwrap();
        assert_eq!(json, "\"*.example.com\"");
        assert!(serde_json::from_str::<WebRule>("\"bad host!\"").is_err());
        let app: AppRule = serde_json::from_str("\"/usr/bin/steam\"").unwrap();
        assert_eq!(app, AppRule::ExePath("/usr/bin/steam".into()));
    }

    #[test]
    fn exact_domain_matches_apex_and_www_only() {
        let rule = web("example.com");
        assert!(rule.matches_domain("example.com"));
        assert!(rule.matches_domain("WWW.Example.com."));
        assert!(!rule.matches_domain("mail.example.com"));
        assert!(!rule.matches_domain("www.www.example.com"));
        assert!(!rule.matches_domain("notexample.com"));
        assert!(!rule.matches_domain("example.com.evil.net"));
    }

    #[test]
    fn wildcard_matches_subdomains_not_apex() {
        let rule = web("*.example.com");
        assert!(rule.matches_domain("a.example.com"));
        assert!(rule.matches_domain("www.example.com"));
        assert!(rule.matches_domain("a.b.example.com."));
        assert!(!rule.matches_domain("example.com"));
        assert!(!rule.matches_domain("badexample.com"));
        assert!(!rule.matches_domain(".example.com"));
    }

    #[test]
    fn keyword_matches_host_and_url() {
        let rule = web("keyword:casino");
        assert!(rule.matches_domain("bestCASINO.net"));
        assert!(rule.matches_url("https://news.example/articles/Casino-reviews"));
        assert!(!rule.matches_domain("example.com"));
    }

    #[test]
    fn path_rule_matches_on_segment_boundary() {
        let rule = web("youtube.com/shorts");
        assert!(rule.matches_url("https://www.youtube.com/shorts"));
        assert!(rule.matches_url("https://youtube.com/shorts/abc?x=1"));
        assert!(rule.matches_url("http://youtube.com/Shorts#frag"));
        assert!(rule.matches_url("https://youtube.com/%73horts/abc"));
        assert!(rule.matches_url("youtube.com/shorts"));
        assert!(rule.matches_url("https://user:pw@youtube.com:443/shorts"));
        assert!(!rule.matches_url("https://youtube.com/shortsfoo"));
        assert!(!rule.matches_url("https://youtube.com/watch?v=shorts"));
        assert!(!rule.matches_url("https://m.youtube.com/shorts"));
        assert!(rule.matches_url("https://youtube.com//shorts"));
        assert!(rule.matches_url("https://youtube.com///shorts/abc"));
        assert!(rule.matches_url("https://youtube.com/shorts//abc"));
        assert!(!rule.matches_domain("youtube.com"));
        assert!(rule.touches_domain("www.youtube.com"));
        assert!(web("*.youtube.com/shorts").matches_url("https://m.youtube.com/shorts/x"));
    }

    #[test]
    fn scheme_only_stripped_before_delimiters() {
        let parsed = ParsedUrl::parse("youtube.com/watch?next=https://docs.rs").unwrap();
        assert_eq!(parsed.host, "youtube.com");
        assert_eq!(parsed.path, "/watch");
        assert!(!web("docs.rs").matches_url("youtube.com/watch?next=https://docs.rs"));
        assert!(web("youtube.com").matches_url("youtube.com/watch?next=https://docs.rs"));

        let parsed = ParsedUrl::parse("example.com/https://foo").unwrap();
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.path, "/https:/foo");
        assert!(!web("foo").matches_url("example.com/https://foo"));
        assert!(web("example.com").matches_url("example.com/https://foo"));
    }

    #[test]
    fn host_rule_matches_urls() {
        let rule = web("example.com");
        assert!(rule.matches_url("https://www.example.com:8443/a"));
        assert!(rule.matches_url("example.com"));
        assert!(!rule.matches_url("https://evil.net/?r=example.com"));
        assert!(!rule.matches_url("https://"));
    }

    #[test]
    fn parsed_url_handles_ipv6_and_ports() {
        let parsed = ParsedUrl::parse("http://[fe80::1]:8080/x").unwrap();
        assert_eq!(parsed.host, "fe80::1");
        assert_eq!(parsed.path, "/x");
        assert_eq!(ParsedUrl::parse("ftp://host?q").unwrap().path, "/");
        assert!(ParsedUrl::parse("http://[broken").is_none());
    }

    #[test]
    fn app_rules_match_path_and_name() {
        let exe: AppRule = "/usr/bin/steam".parse().unwrap();
        assert!(exe.matches(Some(Path::new("/usr/bin/steam")), "steam"));
        assert!(exe.matches(Some(Path::new("/usr//bin/steam")), "x"));
        assert!(!exe.matches(Some(Path::new("/usr/local/bin/steam")), "steam"));
        assert!(!exe.matches(None, "steam"));

        let name: AppRule = "gnome-calculator".parse().unwrap();
        assert!(name.matches(None, "gnome-calculator"));
        assert!(name.matches(None, "gnome-calculato"), "truncated comm");
        assert!(!name.matches(None, "gnome-calc"), "short names must match exactly");
        assert!(name.matches(Some(Path::new("/opt/x/gnome-calculator")), "other"));
        assert!(name.matches(None, "Gnome-Calculator"), "case-insensitive comm match");
        assert!(name.matches(None, "Gnome-Calculato"), "case-insensitive truncated comm match");
        assert!(name.matches(Some(Path::new("/opt/x/Gnome-Calculator")), "other"), "case-insensitive exe name match");

        for (rule_str, app_id) in [("firefox", "Firefox"), ("steam", "Steam"), ("discord", "Discord")] {
            let rule: AppRule = rule_str.parse().unwrap();
            assert!(rule.matches(None, app_id), "expected {rule_str} to match {app_id}");
        }

        let desktop: AppRule = "desktop:org.mozilla.firefox.desktop".parse().unwrap();
        assert!(
            desktop
                .matches_identity(&AppIdentity { desktop_id: Some("ORG.MOZILLA.FIREFOX"), ..AppIdentity::default() })
        );
    }

    #[test]
    fn app_rules_parse_and_normalize_new_variants() {
        let digest = "A".repeat(64);
        let sha: AppRule = format!("sha256: {digest} ").parse().unwrap();
        assert_eq!(sha, AppRule::Sha256("a".repeat(64)));

        let flatpak: AppRule = "flatpak: com.valvesoftware.Steam ".parse().unwrap();
        assert_eq!(flatpak, AppRule::Flatpak("com.valvesoftware.Steam".into()));

        let snap: AppRule = "snap: Discord ".parse().unwrap();
        assert_eq!(snap, AppRule::Snap("discord".into()));

        let appimage_name: AppRule = "appimage: Obsidian-1.5.3.AppImage ".parse().unwrap();
        assert_eq!(appimage_name, AppRule::AppImage("Obsidian-1.5.3.AppImage".into()));

        let appimage_path: AppRule = "appimage:/home/user/Apps/Obsidian.AppImage".parse().unwrap();
        assert_eq!(appimage_path, AppRule::AppImage("/home/user/Apps/Obsidian.AppImage".into()));

        let desktop_bare: AppRule = "desktop: firefox ".parse().unwrap();
        assert_eq!(desktop_bare, AppRule::Desktop("firefox.desktop".into()));

        let desktop_upper_ext: AppRule = "desktop:org.mozilla.firefox.DESKTOP".parse().unwrap();
        assert_eq!(desktop_upper_ext, AppRule::Desktop("org.mozilla.firefox.desktop".into()));

        // `android:<pkg>` preserves case to match Android PackageManager semantics.
        let android_pkg: AppRule = "android: com.Example.App_1 ".parse().unwrap();
        assert_eq!(android_pkg, AppRule::AndroidPackage("com.Example.App_1".into()));

        let unknown_prefix: AppRule = "foo:bar".parse().unwrap();
        assert_eq!(unknown_prefix, AppRule::ProcessName("foo:bar".into()));
    }

    #[test]
    fn app_rules_reject_invalid_variants() {
        assert_eq!("".parse::<AppRule>(), Err(RuleError::Empty));
        assert_eq!("   ".parse::<AppRule>(), Err(RuleError::Empty));

        // Sha256
        assert!(matches!("sha256:".parse::<AppRule>(), Err(RuleError::InvalidSha256(_))));
        assert!(matches!("sha256:abc".parse::<AppRule>(), Err(RuleError::InvalidSha256(_))));
        assert!(matches!(format!("sha256:{}", "a".repeat(63)).parse::<AppRule>(), Err(RuleError::InvalidSha256(_))));
        assert!(matches!(format!("sha256:{}", "a".repeat(65)).parse::<AppRule>(), Err(RuleError::InvalidSha256(_))));
        assert!(matches!(format!("sha256:{}g", "a".repeat(63)).parse::<AppRule>(), Err(RuleError::InvalidSha256(_))));

        // Flatpak
        for bad in [
            "flatpak:",
            "flatpak:steam",
            "flatpak:.foo",
            "flatpak:foo.",
            "flatpak:foo..bar",
            "flatpak:foo/bar",
            "flatpak:com.bad!app",
        ] {
            assert!(matches!(bad.parse::<AppRule>(), Err(RuleError::InvalidFlatpakId(_))), "expected error for {bad}");
        }

        // Snap
        for bad in ["snap:", "snap:   ", "snap:-discord", "snap:discord-", "snap:dis_cord", "snap:foo/bar"] {
            assert!(matches!(bad.parse::<AppRule>(), Err(RuleError::InvalidSnapName(_))), "expected error for {bad}");
        }

        // AppImage
        for bad in ["appimage:", "appimage:   "] {
            assert!(matches!(bad.parse::<AppRule>(), Err(RuleError::InvalidAppImage(_))), "expected error for {bad}");
        }

        // Desktop
        for bad in [
            "desktop:",
            "desktop:   ",
            "desktop:.desktop",
            "desktop:.DESKTOP",
            "desktop:a/b.desktop",
            "desktop:a\\b.desktop",
            "desktop:-tmp-evil",
            "desktop:-etc-passwd.desktop",
            "desktop:..",
            "desktop:foo..bar",
            "desktop:foo\0bar",
        ] {
            assert!(matches!(bad.parse::<AppRule>(), Err(RuleError::InvalidDesktopId(_))), "expected error for {bad}");
        }

        // Android package names require >=2 dot-separated [A-Za-z][A-Za-z0-9_]* segments (<=255 chars).
        let overlong_android = format!("android:com.{}", "a".repeat(252));
        for bad in [
            "android:",
            "android:   ",
            "android:chrome",
            "android:.com.example",
            "android:com.example.",
            "android:com..example",
            "android:1com.example",
            "android:com.1example",
            "android:com._example",
            "android:com.bad-app",
            "android:com.bad/app",
            "android:com.bad app",
            overlong_android.as_str(),
        ] {
            assert!(
                matches!(bad.parse::<AppRule>(), Err(RuleError::InvalidAndroidPackage(_))),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn app_rules_display_and_serde_round_trip() {
        let valid_sha = format!("sha256:{}", "0123456789abcdef".repeat(4));
        let cases = [
            "/usr/bin/steam",
            "steam",
            valid_sha.as_str(),
            "flatpak:com.valvesoftware.Steam",
            "flatpak:org.mozilla.firefox",
            "snap:discord",
            "appimage:Obsidian-1.5.3.AppImage",
            "appimage:/opt/apps/Obsidian.AppImage",
            "desktop:org.mozilla.firefox.desktop",
            "android:com.android.chrome",
            "android:org.mozilla.firefox_beta",
        ];
        for raw in cases {
            let rule: AppRule = raw.parse().unwrap();
            assert_eq!(rule.to_string(), raw);
            let json = serde_json::to_string(&rule).unwrap();
            assert_eq!(json, format!("\"{raw}\""));
            let back: AppRule = serde_json::from_str(&json).unwrap();
            assert_eq!(back, rule);
        }

        assert!(serde_json::from_str::<AppRule>("\"sha256:bad\"").is_err());
        assert!(serde_json::from_str::<AppRule>("\"flatpak:steam\"").is_err());
        assert!(serde_json::from_str::<AppRule>("\"snap:-bad\"").is_err());
        assert!(serde_json::from_str::<AppRule>("\"appimage:\"").is_err());
        assert!(serde_json::from_str::<AppRule>("\"desktop:foo/bar.desktop\"").is_err());
        assert!(serde_json::from_str::<AppRule>("\"android:bad-pkg\"").is_err());
    }

    #[test]
    fn app_rules_match_identity() {
        let sha_rule: AppRule = format!("sha256:{}", "ab".repeat(32)).parse().unwrap();
        let upper_digest = "AB".repeat(32);
        assert!(sha_rule.matches_identity(&AppIdentity { sha256: Some(&upper_digest), ..Default::default() }));
        assert!(!sha_rule.matches_identity(&AppIdentity { sha256: Some(&"cd".repeat(32)), ..Default::default() }));
        assert!(!sha_rule.matches_identity(&AppIdentity::default()));

        let flatpak_rule: AppRule = "flatpak:com.valvesoftware.Steam".parse().unwrap();
        assert!(
            flatpak_rule
                .matches_identity(&AppIdentity { flatpak_id: Some("com.valvesoftware.Steam"), ..Default::default() })
        );
        assert!(
            !flatpak_rule
                .matches_identity(&AppIdentity { flatpak_id: Some("com.valvesoftware.steam"), ..Default::default() })
        );
        assert!(!flatpak_rule.matches_identity(&AppIdentity::default()));

        let snap_rule: AppRule = "snap:discord".parse().unwrap();
        assert!(snap_rule.matches_identity(&AppIdentity { snap_name: Some("Discord"), ..Default::default() }));
        assert!(!snap_rule.matches_identity(&AppIdentity { snap_name: Some("slack"), ..Default::default() }));
        assert!(!snap_rule.matches_identity(&AppIdentity::default()));

        let appimage_abs: AppRule = "appimage:/home/u/Apps/Obsidian.AppImage".parse().unwrap();
        assert!(appimage_abs.matches_identity(&AppIdentity {
            appimage_path: Some(Path::new("/home/u/Apps/Obsidian.AppImage")),
            ..Default::default()
        }));
        assert!(!appimage_abs.matches_identity(&AppIdentity {
            appimage_path: Some(Path::new("/tmp/Obsidian.AppImage")),
            ..Default::default()
        }));

        let appimage_name: AppRule = "appimage:obsidian-1.5.AppImage".parse().unwrap();
        assert!(appimage_name.matches_identity(&AppIdentity {
            appimage_path: Some(Path::new("/home/u/Obsidian-1.5.AppImage")),
            ..Default::default()
        }));
        assert!(appimage_name.matches_identity(&AppIdentity {
            appimage_path: Some(Path::new("/home/u/OBSIDIAN-1.5")),
            ..Default::default()
        }));
        assert!(!appimage_name.matches_identity(&AppIdentity {
            appimage_path: Some(Path::new("/home/u/other.AppImage")),
            ..Default::default()
        }));

        let appimage_stem: AppRule = "appimage:Obsidian".parse().unwrap();
        assert!(appimage_stem.matches_identity(&AppIdentity {
            appimage_path: Some(Path::new("/home/u/obsidian.AppImage")),
            ..Default::default()
        }));
        assert!(!appimage_stem.matches_identity(&AppIdentity::default()));

        let desktop_rule: AppRule = "desktop:org.mozilla.firefox".parse().unwrap();
        assert!(
            desktop_rule.matches_identity(&AppIdentity {
                desktop_id: Some("org.mozilla.firefox.desktop"),
                ..Default::default()
            })
        );
        assert!(
            desktop_rule
                .matches_identity(&AppIdentity { desktop_id: Some("ORG.MOZILLA.FIREFOX"), ..Default::default() })
        );
        assert!(
            !desktop_rule.matches_identity(&AppIdentity { desktop_id: Some("chromium.desktop"), ..Default::default() })
        );
        assert!(!desktop_rule.matches_identity(&AppIdentity::default()));

        // UTF-8 multi-byte safety in suffix stripping
        let utf8_desktop: AppRule = "desktop:🦀a🦀".parse().unwrap();
        assert!(
            utf8_desktop.matches_identity(&AppIdentity { desktop_id: Some("🦀a🦀.desktop"), ..Default::default() })
        );

        // Android package matching is exact and case-sensitive.
        let android_rule: AppRule = "android:com.android.Chrome".parse().unwrap();
        assert!(
            android_rule
                .matches_identity(&AppIdentity { android_package: Some("com.android.Chrome"), ..Default::default() })
        );
        assert!(
            !android_rule
                .matches_identity(&AppIdentity { android_package: Some("com.android.chrome"), ..Default::default() })
        );
        assert!(!android_rule.matches_identity(&AppIdentity { comm: "com.android.Chrome", ..Default::default() }));
        assert!(!android_rule.matches_identity(&AppIdentity::default()));
    }

    #[test]
    fn windows_exe_path_parses_round_trips_and_matches_case_insensitively() {
        let cases =
            [r"C:\Program Files\Steam\steam.exe", "C:/Games/App/game.exe", r"\\fileserver\apps\Steam\steam.exe"];
        for raw in cases {
            let rule: AppRule = raw.parse().unwrap();
            assert_eq!(rule, AppRule::ExePath(raw.to_owned()));
            assert_eq!(rule.to_string(), raw);
            let json = serde_json::to_string(&rule).unwrap();
            let back: AppRule = serde_json::from_str(&json).unwrap();
            assert_eq!(back, rule);
        }

        // Non-absolute drive-relative or unknown prefixes remain ProcessName.
        assert_eq!("C:relative.exe".parse::<AppRule>().unwrap(), AppRule::ProcessName("C:relative.exe".into()));
        assert_eq!(r"\\serveronly".parse::<AppRule>().unwrap(), AppRule::ProcessName(r"\\serveronly".into()));

        // Drive-letter matching: case-insensitive and `/` vs `\` normalized.
        let win_rule: AppRule = r"C:\Program Files\Steam\Steam.exe".parse().unwrap();
        assert!(win_rule.matches(Some(Path::new(r"c:\program files\steam\steam.exe")), "steam.exe"));
        assert!(win_rule.matches(Some(Path::new("c:/program files//steam/STEAM.EXE")), "steam.exe"));
        assert!(win_rule.matches(Some(Path::new(r"C:\Program Files\Steam\Steam.exe\")), "steam.exe"));
        assert!(!win_rule.matches(Some(Path::new(r"D:\Program Files\Steam\Steam.exe")), "steam.exe"));
        assert!(!win_rule.matches(Some(Path::new("/c/Program Files/Steam/Steam.exe")), "steam.exe"));
        assert!(!win_rule.matches(None, "steam.exe"));

        // UNC matching: case-insensitive and `/` vs `\` normalized.
        let unc_rule: AppRule = r"\\Fileserver\Apps\Game.exe".parse().unwrap();
        assert!(unc_rule.matches(Some(Path::new(r"\\FILESERVER\apps\game.exe")), "game.exe"));
        assert!(unc_rule.matches(Some(Path::new(r"\\fileserver/apps//GAME.EXE")), "game.exe"));
        assert!(!unc_rule.matches(Some(Path::new(r"\\other\apps\game.exe")), "game.exe"));
        assert!(!unc_rule.matches(Some(Path::new("//fileserver/apps/game.exe")), "game.exe"));

        // Unix path matching remains strictly case-sensitive.
        let unix_rule: AppRule = "/usr/bin/Steam".parse().unwrap();
        assert!(unix_rule.matches(Some(Path::new("/usr/bin/Steam")), "Steam"));
        assert!(!unix_rule.matches(Some(Path::new("/usr/bin/steam")), "steam"));
    }
}
