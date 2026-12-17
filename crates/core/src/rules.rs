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
//! - App rules: a value starting with `/` is an executable path and compares exactly;
//!   anything else is a process name (see [`AppRule::matches`]).

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const KEYWORD_PREFIX: &str = "keyword:";
const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
/// Linux stores at most this many bytes of a process name (`TASK_COMM_LEN - 1`).
const COMM_LEN: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RuleError {
    #[error("rule is empty")]
    Empty,
    #[error("invalid host name `{0}`")]
    InvalidHost(String),
    #[error("invalid wildcard `{0}`: only a leading `*.` is supported")]
    InvalidWildcard(String),
    #[error("invalid path prefix `{0}`: must be a non-root path without `?` or `#`")]
    InvalidPath(String),
    #[error("keyword must not be empty")]
    EmptyKeyword,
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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum WebRule {
    Host(HostPattern),
    Path { host: HostPattern, prefix: String },
    Keyword(String),
}

impl WebRule {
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
        let input = input.trim();
        if input.is_empty() {
            return Err(RuleError::Empty);
        }
        if let Some(word) = input.strip_prefix(KEYWORD_PREFIX) {
            return Self::keyword(word);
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

/// An application rule. Serialised as its pattern string, like [`WebRule`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum AppRule {
    /// Absolute path of the executable.
    ExePath(String),
    /// Process name as reported by the kernel, or the executable's file name.
    ProcessName(String),
}

impl AppRule {
    /// Matches if the executable path is equal, or the process name matches.
    ///
    /// A process name rule compares against both `name` (the kernel's `comm`) and the
    /// executable's file name.
    /// Because `comm` is truncated to 15 bytes, a 15-byte `name` also matches any longer
    /// rule it is a prefix of.
    pub fn matches(&self, exe: Option<&Path>, name: &str) -> bool {
        match self {
            Self::ExePath(rule) => exe.is_some_and(|exe| exe == Path::new(rule)),
            Self::ProcessName(rule) => {
                let truncated_match = name.len() == COMM_LEN && rule.starts_with(name);
                let exe_name_match = exe.and_then(Path::file_name).is_some_and(|file| file == rule.as_str());
                name == rule || truncated_match || exe_name_match
            }
        }
    }
}

impl FromStr for AppRule {
    type Err = RuleError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let input = input.trim();
        if input.is_empty() {
            return Err(RuleError::Empty);
        }
        if input.starts_with('/') {
            Ok(Self::ExePath(input.to_owned()))
        } else {
            Ok(Self::ProcessName(input.to_owned()))
        }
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
        }
    }
}

/// Lowercases, trims whitespace and strips trailing dots.
pub fn normalize_host(input: &str) -> String {
    input.trim().trim_end_matches('.').to_ascii_lowercase()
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
        assert!(!name.matches(None, "Gnome-Calculator"));
    }
}
