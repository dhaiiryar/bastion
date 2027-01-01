#!/usr/bin/env python3
"""Analyze commits, bump version pins, and parse release commits for Release PR automation."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any, Callable

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
SEMVER_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
CONVENTIONAL_RE = re.compile(
    r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)]+)\))?(?P<bang>!)?:\s+(?P<desc>.+)$"
)
BREAKING_FOOTER_RE = re.compile(r"^BREAKING[ -]CHANGE:\s*(.+)$", re.M)
RELEASE_COMMIT_RE = re.compile(
    r"^chore\(release\): prepare (v\d+\.\d+\.\d+)(?: \(#\d+\))?$"
)
IGNORE_RELEASE_PREFIX_RE = re.compile(r"^chore\(release\):", re.I)

ANDROID_CHANGELOG_MAX = 500
REPO_URL = "https://github.com/dhaiiryar/bastion"


def parse_semver(version: str) -> tuple[int, int, int]:
    match = SEMVER_RE.match(version.strip())
    if not match:
        raise SystemExit(f"Invalid semantic version '{version}' (expected X.Y.Z)")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_semver(parts: tuple[int, int, int]) -> str:
    return f"{parts[0]}.{parts[1]}.{parts[2]}"


def git_run(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def read_cargo_version(repo_root: Path) -> str:
    cargo_path = repo_root / "Cargo.toml"
    with cargo_path.open("rb") as f:
        data = tomllib.load(f)
    version = data.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        raise SystemExit(f"{cargo_path}: missing or invalid [workspace.package].version")
    return version


def find_latest_tag(repo_root: Path) -> str | None:
    raw = git_run(repo_root, "tag", "--merged", "HEAD", "-l", "v*.*.*")
    candidates: list[tuple[tuple[int, int, int], str]] = []
    for line in raw.splitlines():
        tag = line.strip()
        match = SEMVER_TAG_RE.match(tag)
        if not match:
            continue
        semver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        candidates.append((semver, tag))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def parse_commit(full_sha: str, subject: str, body: str) -> dict[str, Any] | None:
    subject = subject.strip()
    if not subject:
        return None
    if IGNORE_RELEASE_PREFIX_RE.match(subject) or subject.startswith("Merge "):
        return None

    match = CONVENTIONAL_RE.match(subject)
    if match:
        ctype = match.group("type").lower()
        scope = match.group("scope")
        bang = bool(match.group("bang"))
        desc = match.group("desc").strip()
    else:
        ctype = "other"
        scope = None
        bang = False
        desc = subject

    breaking_match = BREAKING_FOOTER_RE.search(body or "")
    breaking = bang or bool(breaking_match)
    breaking_note = breaking_match.group(1).strip() if breaking_match else None

    return {
        "sha": full_sha[:7],
        "full_sha": full_sha,
        "type": ctype,
        "scope": scope,
        "breaking": breaking,
        "breaking_note": breaking_note,
        "description": desc,
        "subject": subject,
    }


def collect_commits(repo_root: Path, since_tag: str | None) -> list[dict[str, Any]]:
    rev_range = f"{since_tag}..HEAD" if since_tag else "HEAD"
    raw = git_run(
        repo_root,
        "log",
        "--no-merges",
        "--format=%H%x1f%s%x1f%b%x1e",
        rev_range,
    )
    commits: list[dict[str, Any]] = []
    for record in raw.split("\x1e"):
        record = record.strip()
        if not record:
            continue
        parts = record.split("\x1f", 2)
        if len(parts) < 2:
            continue
        full_sha = parts[0].strip()
        subject = parts[1].strip()
        body = parts[2] if len(parts) > 2 else ""
        parsed = parse_commit(full_sha, subject, body)
        if parsed is not None:
            commits.append(parsed)
    return commits


def categorize_commits(commits: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    categories: dict[str, list[dict[str, Any]]] = {
        "breaking_changes": [],
        "features": [],
        "fixes": [],
        "performance": [],
        "other": [],
    }
    for commit in commits:
        if commit["breaking"]:
            categories["breaking_changes"].append(commit)
        elif commit["type"] == "feat":
            categories["features"].append(commit)
        elif commit["type"] == "fix":
            categories["fixes"].append(commit)
        elif commit["type"] == "perf":
            categories["performance"].append(commit)
        else:
            categories["other"].append(commit)
    return categories


def compute_bump(
    current_version: str, commits: list[dict[str, Any]]
) -> tuple[str, str]:
    major, minor, patch = parse_semver(current_version)
    has_breaking = any(c["breaking"] for c in commits)
    has_feat = any(c["type"] == "feat" for c in commits)
    has_fix_or_perf = any(c["type"] in ("fix", "perf") for c in commits)

    if major == 0:
        if has_breaking or has_feat:
            return "minor", format_semver((0, minor + 1, 0))
        if has_fix_or_perf:
            return "patch", format_semver((0, minor, patch + 1))
        return "none", current_version

    if has_breaking:
        return "major", format_semver((major + 1, 0, 0))
    if has_feat:
        return "minor", format_semver((major, minor + 1, 0))
    if has_fix_or_perf:
        return "patch", format_semver((major, minor, patch + 1))
    return "none", current_version


def sentence_case(text: str) -> str:
    cleaned = " ".join(text.strip().split())
    if not cleaned:
        return ""
    if cleaned[0].islower():
        cleaned = cleaned[0].upper() + cleaned[1:]
    if cleaned[-1] not in ".!?":
        cleaned += "."
    return cleaned


def truncate_at_word_boundary(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    cut = text[: limit - 3]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    cut = cut.rstrip(" ,;:-")
    return cut + "..."


def build_android_changelog(
    next_version: str,
    categories: dict[str, list[dict[str, Any]]],
    max_chars: int = ANDROID_CHANGELOG_MAX,
) -> str:
    header = f"Bastion v{next_version} for Android (API 36)."
    ordered: list[dict[str, Any]] = (
        categories.get("breaking_changes", [])
        + categories.get("features", [])
        + categories.get("fixes", [])
        + categories.get("performance", [])
    )
    if not ordered:
        ordered = categories.get("other", [])

    lines = [header]
    if not ordered:
        lines.append("• Maintenance updates and reliability improvements.")
        return "\n".join(lines)[:max_chars]

    # Reserve 1 char so writing a trailing newline stays <= max_chars.
    effective_limit = max_chars - 1
    for entry in ordered:
        desc = sentence_case(entry["description"])
        if not desc:
            continue
        bullet = f"• {desc}"
        candidate = "\n".join(lines + [bullet])
        if len(candidate) <= effective_limit:
            lines.append(bullet)
            continue
        remaining = effective_limit - len("\n".join(lines)) - 1
        if remaining >= 12 and len(lines) == 1:
            lines.append(truncate_at_word_boundary(bullet, remaining))
        elif remaining >= 20:
            lines.append(truncate_at_word_boundary(bullet, remaining))
        break

    result = "\n".join(lines)
    if len(result) > effective_limit:
        result = truncate_at_word_boundary(result, effective_limit)
    return result


def analyze_repo(repo_root: Path, since_tag: str | None = None) -> dict[str, Any]:
    current_version = read_cargo_version(repo_root)
    resolved_since = since_tag if since_tag is not None else find_latest_tag(repo_root)
    commits = collect_commits(repo_root, resolved_since)
    categories = categorize_commits(commits)
    bump, next_version = compute_bump(current_version, commits)
    next_major = parse_semver(next_version)[0]
    android_changelog = build_android_changelog(next_version, categories)

    return {
        "current_version": current_version,
        "next_version": next_version,
        "since_tag": resolved_since,
        "bump": bump,
        "is_beta": next_major == 0,
        "commit_count": len(commits),
        "categories": categories,
        "android_changelog": android_changelog,
    }


def replace_single(
    text: str,
    pattern: str,
    replacement: str | Callable[[re.Match[str]], str],
    label: str,
    flags: int = 0,
) -> str:
    matches = re.findall(pattern, text, flags=flags)
    if len(matches) != 1:
        raise SystemExit(
            f"{label}: expected exactly 1 match for {pattern!r}, found {len(matches)}"
        )
    return re.sub(pattern, replacement, text, count=1, flags=flags)


def replace_in_block(
    text: str,
    block_pattern: str,
    inner_pattern: str,
    replacement: str,
    label: str,
    block_flags: int = re.S | re.M,
    inner_flags: int = 0,
) -> str:
    block_matches = list(re.finditer(block_pattern, text, flags=block_flags))
    if len(block_matches) != 1:
        raise SystemExit(
            f"{label}: expected exactly 1 block match for {block_pattern!r}, found {len(block_matches)}"
        )
    match = block_matches[0]
    block_text = match.group(0)
    updated_block = replace_single(
        block_text,
        inner_pattern,
        replacement,
        label,
        flags=inner_flags,
    )
    return text[: match.start()] + updated_block + text[match.end() :]


def read_text(path: Path) -> str:
    if not path.is_file():
        raise SystemExit(f"Missing required file: {path}")
    return path.read_text(encoding="utf-8")


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def strip_kotlin_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def read_android_version(gradle_path: Path) -> tuple[str, int]:
    cleaned = strip_kotlin_comments(read_text(gradle_path))
    names = re.findall(r'\bversionName\s*=\s*"([^"]+)"', cleaned)
    if len(names) != 1:
        raise SystemExit(f"{gradle_path}: expected 1 versionName, found {len(names)}")
    codes = re.findall(r"\bversionCode\s*=\s*(\d+)\b", cleaned)
    if len(codes) != 1:
        raise SystemExit(f"{gradle_path}: expected 1 versionCode, found {len(codes)}")
    return names[0], int(codes[0])


def replace_android_version(gradle_text: str, old_version: str, new_version: str, old_code: int, new_code: int, label: str) -> str:
    # Match active assignments outside single-line comments by requiring optional indent only.
    updated = replace_single(
        gradle_text,
        rf'(?m)^(\s*versionName\s*=\s*"){re.escape(old_version)}(")\s*$',
        rf"\g<1>{new_version}\g<2>",
        f"{label} versionName",
    )
    updated = replace_single(
        updated,
        rf"(?m)^(\s*versionCode\s*=\s*){old_code}(\s*)$",
        rf"\g<1>{new_code}\g<2>",
        f"{label} versionCode",
    )
    return updated


def format_changelog_entry(entry: dict[str, Any]) -> str:
    scope = entry.get("scope")
    sha = entry.get("sha", "")
    desc = sentence_case(entry["description"])
    if scope:
        prefix = f"**{scope} (`{sha}`)**: " if sha else f"**{scope}**: "
    else:
        prefix = f"**(`{sha}`)**: " if sha else ""
    return f"- {prefix}{desc}"


def render_changelog_section(
    new_version: str,
    release_date: str,
    categories: dict[str, list[dict[str, Any]]],
) -> str:
    is_beta = parse_semver(new_version)[0] == 0
    suffix = " (Beta)" if is_beta else ""
    lines = [f"## [{new_version}] - {release_date}{suffix}"]

    sections = [
        ("Breaking Changes", categories.get("breaking_changes", [])),
        ("Added", categories.get("features", [])),
        ("Fixed", categories.get("fixes", [])),
        ("Performance", categories.get("performance", [])),
        ("Changed", categories.get("other", [])),
    ]
    any_entries = False
    for heading, entries in sections:
        if not entries:
            continue
        any_entries = True
        lines.append("")
        lines.append(f"### {heading}")
        lines.append("")
        for entry in entries:
            lines.append(format_changelog_entry(entry))

    if not any_entries:
        lines.append("")
        lines.append("### Changed")
        lines.append("")
        lines.append("- Maintenance updates and release preparation.")

    return "\n".join(lines)


def update_changelog(
    changelog_text: str,
    old_version: str,
    new_version: str,
    release_date: str,
    categories: dict[str, list[dict[str, Any]]],
) -> str:
    section = render_changelog_section(new_version, release_date, categories)
    existing_header = re.search(
        rf"(?m)^## \[{re.escape(new_version)}\][^\n]*$", changelog_text
    )

    if old_version == new_version and existing_header:
        next_header = re.search(r"(?m)^(## \[|\[Unreleased\]:)", changelog_text[existing_header.end() :])
        end_pos = (
            existing_header.end() + next_header.start()
            if next_header
            else len(changelog_text)
        )
        return (
            changelog_text[: existing_header.start()]
            + section
            + "\n\n"
            + changelog_text[end_pos:].lstrip("\n")
        )

    if existing_header:
        raise SystemExit(
            f"CHANGELOG.md already contains a section for [{new_version}] while Cargo.toml is at {old_version}"
        )

    changelog_text = replace_single(
        changelog_text,
        r"(?m)^(## \[Unreleased\]\s*)$",
        lambda m: f"{m.group(1)}\n\n{section}\n",
        "CHANGELOG.md [Unreleased] heading",
    )

    compare_target = f"{REPO_URL}/compare/v{new_version}...HEAD"
    version_compare = f"{REPO_URL}/compare/v{old_version}...v{new_version}"
    changelog_text = replace_single(
        changelog_text,
        rf"(?m)^\[Unreleased\]:\s+{re.escape(REPO_URL)}/compare/v{re.escape(old_version)}\.\.\.HEAD\s*$",
        lambda _m: f"[Unreleased]: {compare_target}\n[{new_version}]: {version_compare}",
        "CHANGELOG.md [Unreleased] compare link",
    )
    return changelog_text


def update_readme(readme_text: str, old_version: str, new_version: str) -> str:
    new_major = parse_semver(new_version)[0]
    if new_major == 0:
        readme_text = replace_single(
            readme_text,
            rf"(?m)^(> \*\*Beta:\*\* )v{re.escape(old_version)}( is currently a beta release\.)",
            rf"\g<1>v{new_version}\g<2>",
            "README.md beta banner",
        )
    readme_text = replace_single(
        readme_text,
        rf"bastion-extension-chrome-v{re.escape(old_version)}\.zip",
        f"bastion-extension-chrome-v{new_version}.zip",
        "README.md Chrome extension filename",
    )
    readme_text = replace_single(
        readme_text,
        rf"bastion-extension-firefox-v{re.escape(old_version)}\.xpi",
        f"bastion-extension-firefox-v{new_version}.xpi",
        "README.md Firefox extension filename",
    )
    readme_text = replace_single(
        readme_text,
        rf"bastion-extension-firefox-android-v{re.escape(old_version)}\.xpi",
        f"bastion-extension-firefox-android-v{new_version}.xpi",
        "README.md Firefox for Android extension filename",
    )
    readme_text = replace_single(
        readme_text,
        rf"(\.github/workflows/release\.yml@refs/tags/)v{re.escape(old_version)}\b",
        rf"\g<1>v{new_version}",
        "README.md Cosign certificate identity",
    )
    return readme_text


def update_fdroid_recipe(
    text: str,
    old_version: str,
    new_version: str,
    old_code: int,
    new_code: int,
) -> str:
    text = replace_single(
        text,
        rf"(?m)^(# Current values reflect )v{re.escape(old_version)}( release prep \(versionCode ){old_code}(, versionName ){re.escape(old_version)}(\)\.)",
        rf"\g<1>v{new_version}\g<2>{new_code}\g<3>{new_version}\g<4>",
        "packaging/fdroid/app.bastion.mobile.yml header comment",
    )
    text = replace_single(
        text,
        rf"(?m)^(# Before submitting upstream, update `commit` to the tagged )v{re.escape(old_version)}( commit SHA and verify with)",
        rf"\g<1>v{new_version}\g<2>",
        "packaging/fdroid/app.bastion.mobile.yml header commit comment",
    )
    text = replace_single(
        text,
        rf"(?m)^(\s*# Draft build block aligned with android/app/build\.gradle\.kts for )v{re.escape(old_version)}(\.)",
        rf"\g<1>v{new_version}\g<2>",
        "packaging/fdroid/app.bastion.mobile.yml build block comment",
    )
    text = replace_single(
        text,
        rf"(?m)^(\s*# Replace `commit` with the tagged )v{re.escape(old_version)}( commit SHA before submitting upstream\.)",
        rf"\g<1>v{new_version}\g<2>",
        "packaging/fdroid/app.bastion.mobile.yml build block commit comment",
    )
    text = replace_single(
        text,
        rf"(?m)^(\s*-\s*versionName:\s*){re.escape(old_version)}\s*$",
        rf"\g<1>{new_version}",
        "packaging/fdroid/app.bastion.mobile.yml build versionName",
    )
    text = replace_single(
        text,
        rf"(?m)^(\s*versionCode:\s*){old_code}\s*$",
        rf"\g<1>{new_code}",
        "packaging/fdroid/app.bastion.mobile.yml build versionCode",
    )
    text = replace_single(
        text,
        rf"(?m)^(CurrentVersion:\s*){re.escape(old_version)}\s*$",
        rf"\g<1>{new_version}",
        "packaging/fdroid/app.bastion.mobile.yml CurrentVersion",
    )
    text = replace_single(
        text,
        rf"(?m)^(CurrentVersionCode:\s*){old_code}\s*$",
        rf"\g<1>{new_code}",
        "packaging/fdroid/app.bastion.mobile.yml CurrentVersionCode",
    )
    return text


def bump_repo(
    repo_root: Path,
    new_version: str,
    release_date: str,
    changelog_json: Path | None,
    skip_cargo_lock: bool,
) -> dict[str, Any]:
    parse_semver(new_version)
    try:
        dt.date.fromisoformat(release_date)
    except ValueError as exc:
        raise SystemExit(f"Invalid --date '{release_date}' (expected YYYY-MM-DD): {exc}")

    old_version = read_cargo_version(repo_root)
    is_rerun = old_version == new_version

    if changelog_json is not None:
        analysis = json.loads(read_text(changelog_json))
    else:
        analysis = analyze_repo(repo_root)

    categories = analysis.get("categories") or {
        "breaking_changes": [],
        "features": [],
        "fixes": [],
        "performance": [],
        "other": [],
    }
    android_changelog = build_android_changelog(new_version, categories)

    gradle_path = repo_root / "android/app/build.gradle.kts"
    old_android_ver, old_code = read_android_version(gradle_path)
    if old_android_ver != old_version:
        raise SystemExit(
            f"android/app/build.gradle.kts versionName '{old_android_ver}' != Cargo.toml '{old_version}'"
        )
    new_code = old_code if is_rerun else old_code + 1

    # Cargo.toml ([workspace.package].version)
    cargo_path = repo_root / "Cargo.toml"
    cargo_text = read_text(cargo_path)
    updated_cargo = replace_in_block(
        cargo_text,
        r"^\[workspace\.package\]\s*\n(.*?)(?=^\[|\Z)",
        rf'(?m)^(version\s*=\s*"){re.escape(old_version)}(")\s*$',
        rf"\g<1>{new_version}\g<2>",
        "Cargo.toml [workspace.package].version",
    )

    # extension/package.json
    ext_pkg_path = repo_root / "extension/package.json"
    updated_ext_pkg = replace_single(
        read_text(ext_pkg_path),
        rf'(?m)^(\s*"version"\s*:\s*"){re.escape(old_version)}(",?\s*)$',
        rf"\g<1>{new_version}\g<2>",
        "extension/package.json version",
    )

    # extension/build.mjs (both baseManifest and createFirefoxAndroidManifest)
    ext_build_path = repo_root / "extension/build.mjs"
    updated_ext_build = replace_in_block(
        read_text(ext_build_path),
        r"^function\s+baseManifest\s*\(\)\s*\{(.*?)^\}",
        rf'(\bversion:\s*"){re.escape(old_version)}(")',
        rf"\g<1>{new_version}\g<2>",
        "extension/build.mjs baseManifest() version",
    )
    updated_ext_build = replace_in_block(
        updated_ext_build,
        r"^function\s+createFirefoxAndroidManifest\s*\(\)\s*\{(.*?)^\}",
        rf'(\bversion:\s*"){re.escape(old_version)}(")',
        rf"\g<1>{new_version}\g<2>",
        "extension/build.mjs createFirefoxAndroidManifest() version",
    )

    # packaging/rpm/bastion.spec
    rpm_path = repo_root / "packaging/rpm/bastion.spec"
    updated_rpm = replace_single(
        read_text(rpm_path),
        rf"(?m)(%global\s+bastion_version\s+){re.escape(old_version)}(\s*\}}?)",
        rf"\g<1>{new_version}\g<2>",
        "packaging/rpm/bastion.spec %global bastion_version",
    )

    # packaging/aur/PKGBUILD & .SRCINFO
    aur_pkgbuild_path = repo_root / "packaging/aur/PKGBUILD"
    updated_aur_pkgbuild = replace_single(
        read_text(aur_pkgbuild_path),
        rf"(?m)^(pkgver=){re.escape(old_version)}\s*$",
        rf"\g<1>{new_version}",
        "packaging/aur/PKGBUILD pkgver",
    )
    updated_aur_pkgbuild = replace_single(
        updated_aur_pkgbuild,
        r"(?m)^(pkgrel=)\d+\s*$",
        r"\g<1>1",
        "packaging/aur/PKGBUILD pkgrel",
    )

    aur_srcinfo_path = repo_root / "packaging/aur/.SRCINFO"
    updated_aur_srcinfo = replace_single(
        read_text(aur_srcinfo_path),
        rf"(?m)^(\s*pkgver\s*=\s*){re.escape(old_version)}\s*$",
        rf"\g<1>{new_version}",
        "packaging/aur/.SRCINFO pkgver",
    )
    updated_aur_srcinfo = replace_single(
        updated_aur_srcinfo,
        r"(?m)^(\s*pkgrel\s*=\s*)\d+\s*$",
        r"\g<1>1",
        "packaging/aur/.SRCINFO pkgrel",
    )
    updated_aur_srcinfo = replace_single(
        updated_aur_srcinfo,
        rf"(?m)^(\s*source\s*=\s*bastion-v){re.escape(old_version)}(\.tar\.gz::https://github\.com/dhaiiryar/bastion/archive/refs/tags/v){re.escape(old_version)}(\.tar\.gz)\s*$",
        rf"\g<1>{new_version}\g<2>{new_version}\g<3>",
        "packaging/aur/.SRCINFO source tag URL",
    )

    # packaging/aur/bastion-bin/PKGBUILD & .SRCINFO
    aur_bin_pkgbuild_path = repo_root / "packaging/aur/bastion-bin/PKGBUILD"
    updated_aur_bin_pkgbuild = replace_single(
        read_text(aur_bin_pkgbuild_path),
        rf"(?m)^(pkgver=){re.escape(old_version)}\s*$",
        rf"\g<1>{new_version}",
        "packaging/aur/bastion-bin/PKGBUILD pkgver",
    )
    updated_aur_bin_pkgbuild = replace_single(
        updated_aur_bin_pkgbuild,
        r"(?m)^(pkgrel=)\d+\s*$",
        r"\g<1>1",
        "packaging/aur/bastion-bin/PKGBUILD pkgrel",
    )

    aur_bin_srcinfo_path = repo_root / "packaging/aur/bastion-bin/.SRCINFO"
    updated_aur_bin_srcinfo = replace_single(
        read_text(aur_bin_srcinfo_path),
        rf"(?m)^(\s*pkgver\s*=\s*){re.escape(old_version)}\s*$",
        rf"\g<1>{new_version}",
        "packaging/aur/bastion-bin/.SRCINFO pkgver",
    )
    updated_aur_bin_srcinfo = replace_single(
        updated_aur_bin_srcinfo,
        r"(?m)^(\s*pkgrel\s*=\s*)\d+\s*$",
        r"\g<1>1",
        "packaging/aur/bastion-bin/.SRCINFO pkgrel",
    )
    for arch in ("x86_64", "aarch64"):
        updated_aur_bin_srcinfo = replace_single(
            updated_aur_bin_srcinfo,
            rf"(?m)^(\s*source_{arch}\s*=\s*https://github\.com/dhaiiryar/bastion/releases/download/v){re.escape(old_version)}(/bastion-v){re.escape(old_version)}(-linux-{arch}\.tar\.gz)\s*$",
            rf"\g<1>{new_version}\g<2>{new_version}\g<3>",
            f"packaging/aur/bastion-bin/.SRCINFO source_{arch}",
        )

    # android/app/build.gradle.kts
    updated_gradle = replace_android_version(
        read_text(gradle_path),
        old_version,
        new_version,
        old_code,
        new_code,
        "android/app/build.gradle.kts",
    )

    # packaging/fdroid/app.bastion.mobile.yml
    fdroid_path = repo_root / "packaging/fdroid/app.bastion.mobile.yml"
    updated_fdroid = update_fdroid_recipe(
        read_text(fdroid_path),
        old_version,
        new_version,
        old_code,
        new_code,
    )

    # CHANGELOG.md
    changelog_path = repo_root / "CHANGELOG.md"
    updated_changelog = update_changelog(
        read_text(changelog_path),
        old_version,
        new_version,
        release_date,
        categories,
    )

    # README.md
    readme_path = repo_root / "README.md"
    updated_readme = update_readme(read_text(readme_path), old_version, new_version)

    # Validate all replacements succeeded in memory before writing any file.
    write_text(cargo_path, updated_cargo)
    write_text(ext_pkg_path, updated_ext_pkg)
    write_text(ext_build_path, updated_ext_build)
    write_text(rpm_path, updated_rpm)
    write_text(aur_pkgbuild_path, updated_aur_pkgbuild)
    write_text(aur_srcinfo_path, updated_aur_srcinfo)
    write_text(aur_bin_pkgbuild_path, updated_aur_bin_pkgbuild)
    write_text(aur_bin_srcinfo_path, updated_aur_bin_srcinfo)
    write_text(gradle_path, updated_gradle)
    write_text(fdroid_path, updated_fdroid)
    write_text(changelog_path, updated_changelog)
    write_text(readme_path, updated_readme)

    fastlane_path = (
        repo_root / f"fastlane/metadata/android/en-US/changelogs/{new_code}.txt"
    )
    write_text(fastlane_path, android_changelog + "\n")

    if not skip_cargo_lock:
        cargo_bin = shutil.which("cargo")
        if cargo_bin is None:
            raise SystemExit("cargo is not installed; pass --skip-cargo-lock only for tests")
        proc = subprocess.run(
            [cargo_bin, "metadata", "--format-version", "1"],
            cwd=str(repo_root),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise SystemExit(f"cargo metadata failed: {proc.stderr.strip()}")

    return {
        "old_version": old_version,
        "new_version": new_version,
        "old_version_code": old_code,
        "new_version_code": new_code,
        "fastlane_changelog": str(fastlane_path.relative_to(repo_root)),
        "is_rerun": is_rerun,
    }


def parse_release_commit_tag(message: str) -> str:
    first_line = (message.splitlines() or [""])[0].strip()
    match = RELEASE_COMMIT_RE.match(first_line)
    return match.group(1) if match else ""


def cmd_analyze(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    result = analyze_repo(repo_root, since_tag=args.since)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"Current version: {result['current_version']}")
    print(f"Since tag: {result['since_tag'] or '(none)'}")
    print(f"Bump: {result['bump']}")
    print(f"Next version: {result['next_version']}")
    print(f"Beta: {result['is_beta']}")
    print(f"Commits analyzed: {result['commit_count']}")
    cats = result["categories"]
    for key, label in (
        ("breaking_changes", "Breaking Changes"),
        ("features", "Features"),
        ("fixes", "Fixes"),
        ("performance", "Performance"),
        ("other", "Other"),
    ):
        entries = cats[key]
        if not entries:
            continue
        print(f"\n{label}:")
        for entry in entries:
            print(f"  - {entry['sha']} {entry['subject']}")
    print("\nAndroid changelog:")
    print(result["android_changelog"])
    return 0


def cmd_bump(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    changelog_json = Path(args.changelog_json).resolve() if args.changelog_json else None
    result = bump_repo(
        repo_root=repo_root,
        new_version=args.version,
        release_date=args.date,
        changelog_json=changelog_json,
        skip_cargo_lock=args.skip_cargo_lock,
    )
    print(
        f"Bumped {result['old_version']} -> {result['new_version']} "
        f"(Android versionCode {result['old_version_code']} -> {result['new_version_code']})"
    )
    return 0


def cmd_parse_release_commit(args: argparse.Namespace) -> int:
    tag = parse_release_commit_tag(args.message)
    if tag:
        print(tag)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_p = subparsers.add_parser("analyze", help="Analyze commits since latest tag.")
    analyze_p.add_argument("--since", default=None, help="Override base tag (e.g. v0.2.1).")
    analyze_p.add_argument("--repo-root", default=".", help="Repository root path.")
    analyze_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    analyze_p.set_defaults(func=cmd_analyze)

    bump_p = subparsers.add_parser("bump", help="Bump all synchronized release version pins.")
    bump_p.add_argument("--version", required=True, help="Target version (X.Y.Z).")
    bump_p.add_argument(
        "--date",
        default=dt.datetime.now(dt.timezone.utc).date().isoformat(),
        help="Release date (YYYY-MM-DD, defaults to UTC today).",
    )
    bump_p.add_argument(
        "--changelog-json",
        default=None,
        help="Path to JSON output from `analyze --json`.",
    )
    bump_p.add_argument("--repo-root", default=".", help="Repository root path.")
    bump_p.add_argument(
        "--skip-cargo-lock",
        action="store_true",
        help="Skip running `cargo metadata` to refresh Cargo.lock (tests only).",
    )
    bump_p.set_defaults(func=cmd_bump)

    parse_p = subparsers.add_parser(
        "parse-release-commit",
        help="Print vX.Y.Z if commit message is a release PR commit.",
    )
    parse_p.add_argument("--message", required=True, help="Commit message or subject.")
    parse_p.set_defaults(func=cmd_parse_release_commit)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
