#!/usr/bin/env python3
"""Validate Android versionName against release tag version and monotonic versionCode."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SEMVER_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def strip_kotlin_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def parse_android_version(gradle_text: str, source_label: str) -> tuple[str, int]:
    cleaned = strip_kotlin_comments(gradle_text)
    names = re.findall(r'\bversionName\s*=\s*"([^"]+)"', cleaned)
    if len(names) != 1:
        raise SystemExit(
            f"{source_label}: expected exactly 1 versionName assignment, found {len(names)}"
        )
    codes = re.findall(r"\bversionCode\s*=\s*(\d+)\b", cleaned)
    if len(codes) != 1:
        raise SystemExit(
            f"{source_label}: expected exactly 1 integer versionCode assignment, found {len(codes)}"
        )
    version_code = int(codes[0])
    if version_code < 1:
        raise SystemExit(
            f"{source_label}: versionCode must be >= 1, found {version_code}"
        )
    return names[0], version_code


def parse_semver(version: str) -> tuple[int, int, int] | None:
    match = SEMVER_RE.match(version)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def git_output(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_root), *args],
        text=True,
        capture_output=True,
        check=False,
    )


def find_previous_android_version_code(
    repo_root: Path,
    gradle_rel: str,
    expected_version: str,
    current_tag: str | None,
) -> tuple[str, int] | None:
    tags_proc = git_output(repo_root, "tag", "-l", "v*.*.*")
    if tags_proc.returncode != 0:
        raise SystemExit(f"git tag failed: {tags_proc.stderr.strip()}")

    expected_semver = parse_semver(expected_version)
    candidates: list[tuple[tuple[int, int, int], str]] = []
    for raw_tag in tags_proc.stdout.splitlines():
        tag = raw_tag.strip()
        if not tag or tag == current_tag:
            continue
        match = SEMVER_TAG_RE.match(tag)
        if not match:
            continue
        tag_semver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        if expected_semver is not None and tag_semver >= expected_semver:
            continue
        candidates.append((tag_semver, tag))

    candidates.sort(key=lambda item: item[0], reverse=True)
    for _, tag in candidates:
        show_proc = git_output(repo_root, "show", f"{tag}:{gradle_rel}")
        if show_proc.returncode != 0:
            continue
        _, prev_code = parse_android_version(show_proc.stdout, f"{tag}:{gradle_rel}")
        return tag, prev_code
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--version",
        required=True,
        help="Expected release version without leading 'v' (e.g. 0.2.0).",
    )
    parser.add_argument(
        "--gradle-file",
        default="android/app/build.gradle.kts",
        help="Repository-relative path to the Android app build.gradle.kts.",
    )
    parser.add_argument(
        "--current-tag",
        default=None,
        help="Current release tag to exclude from prior-tag lookup (e.g. v0.2.0).",
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to the git repository root.",
    )
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    gradle_rel = Path(args.gradle_file).as_posix()
    gradle_path = repo_root / gradle_rel
    if not gradle_path.is_file():
        raise SystemExit(f"Missing Gradle file: {gradle_path}")

    version_name, version_code = parse_android_version(
        gradle_path.read_text(encoding="utf-8"), gradle_rel
    )

    if version_name != args.version:
        raise SystemExit(
            f"{gradle_rel} versionName '{version_name}' != '{args.version}'"
        )

    previous = find_previous_android_version_code(
        repo_root, gradle_rel, args.version, args.current_tag
    )
    if previous is None:
        print(
            f"Validated Android versionName={version_name} versionCode={version_code} "
            "(no prior release tag contains Android Gradle config)."
        )
        return 0

    prev_tag, prev_code = previous
    if version_code <= prev_code:
        raise SystemExit(
            f"{gradle_rel} versionCode {version_code} must be strictly greater than "
            f"{prev_tag} versionCode {prev_code}"
        )

    print(
        f"Validated Android versionName={version_name} versionCode={version_code} "
        f"(> {prev_tag} versionCode {prev_code})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
