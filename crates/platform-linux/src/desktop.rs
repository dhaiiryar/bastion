//! Freedesktop `.desktop` entry parsing and XDG application resolution.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use bastion_core::AppRule;

const DEFAULT_SYSTEM_APP_DIRS: &[&str] = &[
    "/usr/share/applications",
    "/usr/local/share/applications",
    "/var/lib/flatpak/exports/share/applications",
    "/var/lib/snapd/desktop/applications",
];

/// Parses a `.desktop` file's `[Desktop Entry]` section into deduplicated [`AppRule`]s.
///
/// Extracts executable, Flatpak, and Snap rules from `Exec=`, `TryExec=`, `X-Flatpak=`,
/// and `X-SnapInstanceName=`. Parsing stops when another `[...]` section begins after
/// `[Desktop Entry]`.
pub fn parse_desktop_entry(contents: &str) -> Vec<AppRule> {
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let mut in_desktop_entry = false;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_desktop_entry {
                break;
            }
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }

        match key {
            "Exec" => {
                if let Some(rule) = parse_exec_value(val) {
                    push_unique(&mut rules, &mut seen, rule);
                }
            }
            "TryExec" => {
                if let Some(rule) = command_to_rule(val) {
                    push_unique(&mut rules, &mut seen, rule);
                }
            }
            "X-Flatpak" => {
                if let Ok(rule) = format!("flatpak:{val}").parse::<AppRule>() {
                    push_unique(&mut rules, &mut seen, rule);
                }
            }
            "X-SnapInstanceName" => {
                let snap = val.split('_').next().unwrap_or(val);
                if let Ok(rule) = format!("snap:{snap}").parse::<AppRule>() {
                    push_unique(&mut rules, &mut seen, rule);
                }
            }
            _ => {}
        }
    }

    rules
}

/// Resolves `.desktop` application IDs across configured XDG application directories.
#[derive(Debug, Clone)]
pub struct DesktopResolver {
    dirs: Vec<PathBuf>,
}

impl Default for DesktopResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopResolver {
    /// Creates a [`DesktopResolver`] configured with standard Linux XDG application directories.
    pub fn new() -> Self {
        let mut dirs: Vec<PathBuf> = DEFAULT_SYSTEM_APP_DIRS.iter().map(PathBuf::from).collect();

        if let Ok(entries) = fs::read_dir("/home") {
            let mut home_dirs = Vec::new();
            for entry in entries.flatten() {
                let app_dir = entry.path().join(".local/share/applications");
                if app_dir.is_dir() {
                    home_dirs.push(app_dir);
                }
            }
            home_dirs.sort();
            dirs.extend(home_dirs);
        }

        Self { dirs }
    }

    /// Creates a [`DesktopResolver`] searching the supplied directories in order.
    pub fn with_dirs(dirs: Vec<PathBuf>) -> Self {
        Self { dirs }
    }

    /// Resolves a single `.desktop` ID into its extracted [`AppRule`]s.
    pub fn resolve_desktop_id(&self, desktop_id: &str) -> Vec<AppRule> {
        let Some(filename) = normalize_desktop_filename(desktop_id) else {
            return Vec::new();
        };

        for dir in &self.dirs {
            let direct = dir.join(&filename);
            if let Ok(contents) = fs::read_to_string(&direct) {
                return parse_desktop_entry(&contents);
            }

            // Freedesktop spec maps `vendor-app.desktop` to `vendor/app.desktop` in subdirs.
            if let Some(stem) = filename.strip_suffix(".desktop")
                && stem.contains('-')
            {
                let nested_rel = format!("{}.desktop", stem.replace('-', "/"));
                if !nested_rel.starts_with('/')
                    && Path::new(&nested_rel).components().all(|c| matches!(c, Component::Normal(_)))
                {
                    let nested = dir.join(nested_rel);
                    if let Ok(contents) = fs::read_to_string(&nested) {
                        return parse_desktop_entry(&contents);
                    }
                }
            }
        }

        Vec::new()
    }

    /// Resolves multiple `.desktop` IDs and returns deduplicated [`AppRule`]s in order.
    pub fn resolve_many(&self, desktop_ids: &[String]) -> Vec<AppRule> {
        let mut rules = Vec::new();
        let mut seen = HashSet::new();

        for id in desktop_ids {
            for rule in self.resolve_desktop_id(id) {
                push_unique(&mut rules, &mut seen, rule);
            }
        }

        rules
    }
}

fn push_unique(rules: &mut Vec<AppRule>, seen: &mut HashSet<AppRule>, rule: AppRule) {
    if seen.insert(rule.clone()) {
        rules.push(rule);
    }
}

fn normalize_desktop_filename(desktop_id: &str) -> Option<String> {
    let trimmed = desktop_id.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(['-', '.'])
        || trimmed.contains(['/', '\\', '\0'])
        || trimmed.contains("..")
    {
        return None;
    }

    let stem = strip_desktop_suffix(trimmed);
    if stem.is_empty() || stem.starts_with(['-', '.']) {
        return None;
    }

    let filename = format!("{stem}.desktop");
    let mut components = Path::new(&filename).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return None;
    }

    Some(filename)
}

fn strip_desktop_suffix(s: &str) -> &str {
    const SUFFIX: &str = ".desktop";
    let prefix_len = s.len().saturating_sub(SUFFIX.len());
    if s.len() >= SUFFIX.len() && s.is_char_boundary(prefix_len) && s[prefix_len..].eq_ignore_ascii_case(SUFFIX) {
        &s[..prefix_len]
    } else {
        s
    }
}

fn parse_exec_value(exec: &str) -> Option<AppRule> {
    let tokens = split_exec_args(exec);
    let filtered: Vec<&str> =
        tokens.iter().map(String::as_str).filter(|arg| !arg.is_empty() && !is_desktop_field_code(arg)).collect();

    let (cmd, rest) = strip_env_prefix(&filtered)?;
    let cmd_basename = Path::new(cmd).file_name().and_then(|s| s.to_str()).unwrap_or(cmd);

    if cmd_basename == "flatpak"
        && let Some(app_id) = extract_flatpak_run_app_id(rest)
        && let Ok(rule) = format!("flatpak:{app_id}").parse::<AppRule>()
    {
        return Some(rule);
    }

    if let Some(snap_target) = cmd.strip_prefix("/snap/bin/") {
        let snap_name = snap_target.split('.').next().unwrap_or(snap_target);
        if let Ok(rule) = format!("snap:{snap_name}").parse::<AppRule>() {
            return Some(rule);
        }
    }

    command_to_rule(cmd)
}

fn command_to_rule(cmd: &str) -> Option<AppRule> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('/') {
        Some(AppRule::ExePath(trimmed.to_owned()))
    } else {
        Some(AppRule::ProcessName(trimmed.to_owned()))
    }
}

fn is_desktop_field_code(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    bytes.len() == 2 && bytes[0] == b'%' && bytes[1] != b'%'
}

fn strip_env_prefix<'a>(args: &'a [&'a str]) -> Option<(&'a str, &'a [&'a str])> {
    let first = *args.first()?;
    let basename = Path::new(first).file_name().and_then(|s| s.to_str()).unwrap_or(first);
    if basename != "env" {
        return Some((first, &args[1..]));
    }

    let mut idx = 1;
    while idx < args.len() {
        let arg = args[idx];
        if arg == "--" {
            idx += 1;
            break;
        }
        if matches!(arg, "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string") {
            idx += 2;
            continue;
        }
        if arg.starts_with('-') {
            idx += 1;
            continue;
        }
        if arg.contains('=') && !arg.starts_with('/') {
            idx += 1;
            continue;
        }
        return Some((arg, &args[idx + 1..]));
    }

    let cmd = *args.get(idx)?;
    Some((cmd, &args[idx + 1..]))
}

pub(crate) fn extract_flatpak_run_app_id<'a>(args: &'a [&'a str]) -> Option<&'a str> {
    let mut idx = 0;
    // Skip any top-level flatpak flags before `run`.
    while idx < args.len() && args[idx].starts_with('-') {
        idx += 1;
    }
    if args.get(idx).copied() != Some("run") {
        return None;
    }
    idx += 1;

    while idx < args.len() {
        let arg = args[idx];
        if arg == "--" {
            idx += 1;
            break;
        }
        if arg.starts_with('-') {
            // Handle `--flag value` style options without `=`.
            if !arg.contains('=')
                && matches!(arg, "--branch" | "--arch" | "--command" | "--cwd" | "--env" | "--filesystem")
            {
                idx += 2;
            } else {
                idx += 1;
            }
            continue;
        }
        return Some(arg);
    }

    args.get(idx).copied()
}

fn split_exec_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                c if c.is_ascii_whitespace() => {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                c => {
                    in_token = true;
                    current.push(c);
                }
            },
            Some(_) => unreachable!(),
        }
    }

    if in_token {
        args.push(current);
    }

    args
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn parse_desktop_entry_extracts_native_and_stops_at_next_section() {
        let entry = "\
# Comment
[Desktop Entry]
Name=Firefox
Exec=/usr/lib/firefox/firefox %u
TryExec=firefox

[Desktop Action new-window]
Exec=/usr/bin/should-be-ignored --new-window
TryExec=ignored-try-exec
";

        let rules = parse_desktop_entry(entry);
        assert_eq!(
            rules,
            vec![AppRule::ExePath("/usr/lib/firefox/firefox".to_owned()), AppRule::ProcessName("firefox".to_owned()),]
        );
    }

    #[test]
    fn parse_desktop_entry_handles_quotes_escapes_and_env_wrapper() {
        let entry = "\
[Desktop Entry]
Exec=env -u WAYLAND_DISPLAY FOO=bar \"/opt/My App/my-app\" --flag 'arg' %F
TryExec=/opt/My App/my-app
";
        let rules = parse_desktop_entry(entry);
        assert_eq!(rules, vec![AppRule::ExePath("/opt/My App/my-app".to_owned())]);

        let bare_env = "\
[Desktop Entry]
Exec=/usr/bin/env MOZ_ENABLE_WAYLAND=1 firefox %U
";
        assert_eq!(parse_desktop_entry(bare_env), vec![AppRule::ProcessName("firefox".to_owned())]);
    }

    #[test]
    fn parse_desktop_entry_handles_flatpak_and_snap() {
        let flatpak_entry = "\
[Desktop Entry]
Name=Signal
Exec=/usr/bin/flatpak run --branch=stable --arch=x86_64 --command=signal-desktop org.signal.Signal @@u %U @@
X-Flatpak=org.signal.Signal
";
        assert_eq!(parse_desktop_entry(flatpak_entry), vec![AppRule::Flatpak("org.signal.Signal".to_owned())]);

        let snap_entry = "\
[Desktop Entry]
Name=Discord
Exec=env BAMF_DESKTOP_FILE_HINT=/var/lib/snapd/desktop/applications/discord_discord.desktop /snap/bin/discord %U
X-SnapInstanceName=discord
";
        assert_eq!(parse_desktop_entry(snap_entry), vec![AppRule::Snap("discord".to_owned())]);
    }

    #[test]
    fn desktop_resolver_resolves_and_deduplicates_across_dirs() {
        let dir1 = TempDir::new().expect("tempdir 1");
        let dir2 = TempDir::new().expect("tempdir 2");

        fs::write(
            dir1.path().join("org.mozilla.firefox.desktop"),
            "[Desktop Entry]\nExec=/usr/bin/firefox %u\nTryExec=/usr/bin/firefox\n",
        )
        .expect("write firefox desktop");

        fs::write(
            dir2.path().join("com.valvesoftware.Steam.desktop"),
            "[Desktop Entry]\nExec=flatpak run com.valvesoftware.Steam\nX-Flatpak=com.valvesoftware.Steam\n",
        )
        .expect("write steam desktop");

        fs::write(dir2.path().join("duplicate.desktop"), "[Desktop Entry]\nExec=/usr/bin/firefox\n")
            .expect("write duplicate desktop");

        let resolver = DesktopResolver::with_dirs(vec![dir1.path().to_path_buf(), dir2.path().to_path_buf()]);

        assert_eq!(
            resolver.resolve_desktop_id("org.mozilla.firefox"),
            vec![AppRule::ExePath("/usr/bin/firefox".to_owned())]
        );
        assert_eq!(resolver.resolve_desktop_id("../etc/passwd"), Vec::<AppRule>::new());
        assert_eq!(resolver.resolve_desktop_id("foo\\bar.desktop"), Vec::<AppRule>::new());

        let many = resolver.resolve_many(&[
            "org.mozilla.firefox.desktop".to_owned(),
            "com.valvesoftware.Steam.desktop".to_owned(),
            "duplicate.desktop".to_owned(),
            "missing.desktop".to_owned(),
        ]);
        assert_eq!(
            many,
            vec![
                AppRule::ExePath("/usr/bin/firefox".to_owned()),
                AppRule::Flatpak("com.valvesoftware.Steam".to_owned()),
            ]
        );
    }

    #[test]
    fn resolve_desktop_id_rejects_leading_dash_path_escape() {
        let xdg_dir = TempDir::new().expect("xdg tempdir");
        let outside_dir = tempfile::Builder::new().prefix("bastion_outside").tempdir().expect("outside tempdir");
        let outside_desktop = outside_dir.path().join("evil.desktop");
        fs::write(&outside_desktop, "[Desktop Entry]\nExec=/usr/bin/evil\n").expect("write outside desktop");

        let resolver = DesktopResolver::with_dirs(vec![xdg_dir.path().to_path_buf()]);

        let outside_stem = outside_dir.path().join("evil");
        let crafted_id = outside_stem.to_string_lossy().replace('/', "-");
        assert!(crafted_id.starts_with('-'));
        assert_eq!(resolver.resolve_desktop_id(&crafted_id), Vec::<AppRule>::new());
        assert_eq!(resolver.resolve_desktop_id(&format!("{crafted_id}.desktop")), Vec::<AppRule>::new());
        assert_eq!(resolver.resolve_desktop_id("-tmp-evil"), Vec::<AppRule>::new());
        assert_eq!(resolver.resolve_desktop_id("-etc-passwd.desktop"), Vec::<AppRule>::new());
    }
}
