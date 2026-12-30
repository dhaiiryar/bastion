#!/usr/bin/env python3
"""Validate Bastion's Fastlane metadata, F-Droid recipe draft, license hygiene, and ADV docs."""

from __future__ import annotations

import argparse
import pathlib
import re
import struct
import sys

TITLE_MAX = 30
SHORT_DESC_MAX = 80
FULL_DESC_MAX = 4000
CHANGELOG_MAX = 500
ICON_SIZE = 512
ICON_MAX_BYTES = 1024 * 1024
EXPECTED_CARGO_NDK_VERSION = "4.1.2"
PROPRIETARY_SDK_PATTERNS = (
    "com.google.android.gms",
    "com.google.gms",
    "play-services",
    "com.google.firebase",
    "firebase",
    "com.google.android.play",
    "com.huawei.hms",
    "crashlytics",
    "io.sentry",
    "sentry",
    "mixpanel",
    "amplitude",
    "appsflyer",
    "admob",
    "com.android.billingclient",
)


def strip_kotlin_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def read_gradle_pins(gradle_path: pathlib.Path) -> tuple[str, int, str]:
    text = strip_kotlin_comments(gradle_path.read_text(encoding="utf-8"))
    version_names = re.findall(r'\bversionName\s*=\s*"([^"]+)"', text)
    if len(version_names) != 1:
        raise SystemExit(f"{gradle_path}: expected 1 versionName, found {len(version_names)}")
    version_codes = re.findall(r"\bversionCode\s*=\s*(\d+)\b", text)
    if len(version_codes) != 1:
        raise SystemExit(f"{gradle_path}: expected 1 versionCode, found {len(version_codes)}")
    ndk_versions = re.findall(r'\bndkVersion\s*=\s*"([^"]+)"', text)
    if len(ndk_versions) != 1:
        raise SystemExit(f"{gradle_path}: expected 1 ndkVersion, found {len(ndk_versions)}")
    return version_names[0], int(version_codes[0]), ndk_versions[0]


def read_rust_channel(toolchain_path: pathlib.Path) -> str:
    text = toolchain_path.read_text(encoding="utf-8")
    matches = re.findall(r'^\s*channel\s*=\s*"([^"]+)"', text, flags=re.M)
    if len(matches) != 1:
        raise SystemExit(f"{toolchain_path}: expected 1 channel pin, found {len(matches)}")
    return matches[0]


def read_gradle_wrapper_version(wrapper_path: pathlib.Path) -> str:
    text = wrapper_path.read_text(encoding="utf-8")
    match = re.search(r"gradle-([0-9][0-9.]*)-(?:bin|all)\.zip", text)
    if not match:
        raise SystemExit(f"{wrapper_path}: could not parse Gradle wrapper version")
    return match.group(1)


def read_png_dimensions(icon_path: pathlib.Path) -> tuple[int, int]:
    raw = icon_path.read_bytes()
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
        raise SystemExit(f"{icon_path}: not a valid PNG file")
    width, height = struct.unpack(">II", raw[16:24])
    return width, height


def check_text_file(path: pathlib.Path, max_chars: int, label: str) -> str:
    if not path.is_file():
        raise SystemExit(f"Missing {label}: {path}")
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        raise SystemExit(f"{label} is empty: {path}")
    if len(text) > max_chars:
        raise SystemExit(f"{label} exceeds {max_chars} chars ({len(text)}): {path}")
    return text


def check_fastlane(repo_root: pathlib.Path, version_code: int) -> None:
    base = repo_root / "fastlane/metadata/android/en-US"
    check_text_file(base / "title.txt", TITLE_MAX, "Fastlane title")
    check_text_file(base / "short_description.txt", SHORT_DESC_MAX, "Fastlane short_description")
    check_text_file(base / "full_description.txt", FULL_DESC_MAX, "Fastlane full_description")
    check_text_file(
        base / f"changelogs/{version_code}.txt",
        CHANGELOG_MAX,
        f"Fastlane changelog for versionCode {version_code}",
    )

    icon_path = base / "images/icon.png"
    if not icon_path.is_file():
        raise SystemExit(f"Missing Fastlane icon: {icon_path}")
    size_bytes = icon_path.stat().st_size
    if size_bytes == 0 or size_bytes > ICON_MAX_BYTES:
        raise SystemExit(f"Fastlane icon size out of bounds ({size_bytes} bytes): {icon_path}")
    width, height = read_png_dimensions(icon_path)
    if (width, height) != (ICON_SIZE, ICON_SIZE):
        raise SystemExit(
            f"Fastlane icon must be {ICON_SIZE}x{ICON_SIZE}, found {width}x{height}: {icon_path}"
        )

    screenshots_dir = base / "images/phoneScreenshots"
    if not screenshots_dir.is_dir():
        raise SystemExit(f"Missing Fastlane screenshots directory: {screenshots_dir}")


def check_proprietary_sdks(repo_root: pathlib.Path, app_gradle_path: pathlib.Path) -> None:
    gradle_files = (
        app_gradle_path,
        repo_root / "android/build.gradle.kts",
        repo_root / "android/settings.gradle.kts",
    )
    for gradle_file in gradle_files:
        if not gradle_file.is_file():
            raise SystemExit(f"Missing Gradle file: {gradle_file}")
        cleaned = strip_kotlin_comments(gradle_file.read_text(encoding="utf-8"))
        lowered = cleaned.lower()
        hits = [pat for pat in PROPRIETARY_SDK_PATTERNS if pat in lowered]
        if hits:
            raise SystemExit(
                f"{gradle_file}: forbidden proprietary SDK reference(s): {', '.join(hits)}"
            )

    app_cleaned = strip_kotlin_comments(app_gradle_path.read_text(encoding="utf-8"))
    for required in (
        "includeInApk = false",
        "includeInBundle = false",
        "useLegacyPackaging = false",
    ):
        if required not in app_cleaned:
            raise SystemExit(
                f"{app_gradle_path}: missing required reproducibility setting '{required}'"
            )


def check_fdroid_recipe(
    recipe_path: pathlib.Path,
    version_name: str,
    version_code: int,
    ndk_version: str,
    rust_channel: str,
    gradle_version: str,
) -> None:
    if not recipe_path.is_file():
        raise SystemExit(f"Missing F-Droid recipe: {recipe_path}")
    raw = recipe_path.read_text(encoding="utf-8")
    # Check active (non-comment) YAML lines for required pins and flags.
    active = "\n".join(line for line in raw.splitlines() if not line.lstrip().startswith("#"))

    required_patterns = [
        (r"(?m)^License:\s*GPL-3\.0-only\s*$", "License: GPL-3.0-only"),
        (rf"(?m)^CurrentVersion:\s*{re.escape(version_name)}\s*$", f"CurrentVersion: {version_name}"),
        (rf"(?m)^CurrentVersionCode:\s*{version_code}\s*$", f"CurrentVersionCode: {version_code}"),
        (rf"(?m)^\s*-\s*versionName:\s*{re.escape(version_name)}\s*$", f"build versionName: {version_name}"),
        (rf"(?m)^\s*versionCode:\s*{version_code}\s*$", f"build versionCode: {version_code}"),
        (rf'(?m)^\s*ndk:\s*"{re.escape(ndk_version)}"\s*$', f'ndk: "{ndk_version}"'),
        (r"(?m)^\s*subdir:\s*android\s*$", "subdir: android"),
        (
            r"(?m)^\s*output:\s*app/build/outputs/apk/standard/release/app-standard-release-unsigned\.apk\s*$",
            "output: app/build/outputs/apk/standard/release/app-standard-release-unsigned.apk",
        ),
        (rf"--default-toolchain\s+{re.escape(rust_channel)}\b", f"pinned Rust {rust_channel}"),
        (
            rf"cargo install cargo-ndk --version {re.escape(EXPECTED_CARGO_NDK_VERSION)} --locked",
            f"pinned cargo-ndk {EXPECTED_CARGO_NDK_VERSION} --locked",
        ),
        (r"cargo fetch --locked", "cargo fetch --locked"),
        (r"CARGO_NET_OFFLINE=true", "CARGO_NET_OFFLINE=true"),
        (r"unset\s+BASTION_KEYSTORE_PATH\s+BASTION_KEYSTORE_PASSWORD\s+BASTION_KEY_ALIAS\s+BASTION_KEY_PASSWORD", "unset BASTION_KEYSTORE_*"),
        (r"--remap-path-prefix=\$\{REPO_ROOT\}=/workspace", "repo root path remap"),
        (r"--remap-path-prefix=\$\{CARGO_HOME_DIR\}=/cargo", "CARGO_HOME path remap"),
        (r"--remap-path-prefix=\$\{RUSTUP_HOME_DIR\}=/rustup", "RUSTUP_HOME path remap"),
        (r"--remap-path-prefix=\$\{RUSTC_SYSROOT\}=/rustc-sysroot", "rustc sysroot path remap"),
        (
            r"\./gradlew\s+--no-daemon\s+:app:assembleStandardRelease\s*$",
            "Gradle wrapper assembleStandardRelease",
        ),
        (r"build-native\.sh", "build-native.sh invocation"),
        (r"check-elf-alignment\.sh", "check-elf-alignment.sh verification"),
    ]
    if "--dry-run" in active:
        raise SystemExit(
            f"{recipe_path}: do not use --dry-run to prefetch Gradle/Maven dependencies"
        )
    if re.search(r"\./gradlew\b.*--offline\b", active):
        raise SystemExit(
            f"{recipe_path}: do not pass --offline to ./gradlew without a real task-time Maven prefetch"
        )

    for pattern, label in required_patterns:
        if not re.search(pattern, active, flags=re.M):
            raise SystemExit(f"{recipe_path}: missing required recipe directive ({label})")

    if f"Gradle {gradle_version}" not in raw:
        raise SystemExit(f"{recipe_path}: comment must note pinned Gradle {gradle_version}")


def check_docs(repo_root: pathlib.Path) -> None:
    doc_path = repo_root / "docs/android-fdroid.md"
    if not doc_path.is_file():
        raise SystemExit(f"Missing F-Droid/ADV doc: {doc_path}")
    text = doc_path.read_text(encoding="utf-8")
    for token in (
        "android/app/src/main/assets/adi-registration.properties",
        "SHA-256",
        "apksigner verify --print-certs",
        "GPL-3.0-only",
        "fastlane/metadata/android/en-US/",
        "packaging/fdroid/app.bastion.mobile.yml",
        "Do not submit",
    ):
        if token not in text:
            raise SystemExit(f"{doc_path}: missing required documentation item '{token}'")

    # If adi-registration.properties exists, reject empty or placeholder content without blocking real tokens.
    adi_path = repo_root / "android/app/src/main/assets/adi-registration.properties"
    if adi_path.exists():
        adi_text = adi_path.read_text(encoding="utf-8").strip()
        if not adi_text:
            raise SystemExit(f"{adi_path}: file is empty; omit until Google issues a real token")
        placeholder_match = re.search(
            r"(?i)(<[^>]+>|(?:^|[^a-z0-9])(placeholder|todo|replace_me|example|changeme|dummy|fake)(?:$|[^a-z0-9]))",
            adi_text,
        )
        if placeholder_match:
            token = placeholder_match.group(2) or placeholder_match.group(1)
            raise SystemExit(
                f"{adi_path}: contains placeholder token '{token}'; "
                "do not commit fabricated content"
            )

    for link_match in re.finditer(r"\[[^\]]+\]\(([^)#]+)\)", text):
        rel = link_match.group(1)
        if rel.startswith(("http://", "https://", "mailto:")):
            continue
        target = (doc_path.parent / rel).resolve()
        if not target.exists():
            raise SystemExit(f"{doc_path}: broken relative link '{rel}'")

    for referencing in (repo_root / "docs/android-release.md", repo_root / "README.md"):
        ref_text = referencing.read_text(encoding="utf-8")
        if "android-fdroid.md" not in ref_text:
            raise SystemExit(f"{referencing}: missing link to docs/android-fdroid.md")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        default=str(pathlib.Path(__file__).resolve().parents[2]),
        help="Path to the repository root.",
    )
    args = parser.parse_args()
    repo_root = pathlib.Path(args.repo_root).resolve()

    gradle_path = repo_root / "android/app/build.gradle.kts"
    version_name, version_code, ndk_version = read_gradle_pins(gradle_path)
    rust_channel = read_rust_channel(repo_root / "rust-toolchain.toml")
    gradle_version = read_gradle_wrapper_version(
        repo_root / "android/gradle/wrapper/gradle-wrapper.properties"
    )

    check_proprietary_sdks(repo_root, gradle_path)
    check_fastlane(repo_root, version_code)
    check_fdroid_recipe(
        repo_root / "packaging/fdroid/app.bastion.mobile.yml",
        version_name,
        version_code,
        ndk_version,
        rust_channel,
        gradle_version,
    )
    check_docs(repo_root)

    print(
        f"PASS: Fastlane metadata, F-Droid recipe (Rust {rust_channel}, cargo-ndk "
        f"{EXPECTED_CARGO_NDK_VERSION}, NDK {ndk_version}, Gradle {gradle_version}, "
        f"versionName {version_name}, versionCode {version_code}), dependency hygiene, "
        "and ADV docs validated."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
