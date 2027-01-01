#!/usr/bin/env python3
"""Unit tests for .github/scripts/release_pr.py."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / ".github/scripts/release_pr.py"
CHECK_VERSION = REPO_ROOT / "android/scripts/check-version.py"
CHECK_FDROID = REPO_ROOT / "android/scripts/check-fdroid-metadata.py"


def load_module():
    spec = importlib.util.spec_from_file_location("release_pr", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


release_pr = load_module()


def git_run(repo: pathlib.Path, *args: str) -> None:
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.invalid"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.invalid"
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )


class TestAnalyzeAndBumpRules(unittest.TestCase):
    def _parse(self, subject: str, body: str = "", sha: str = "1234567890abcdef"):
        return release_pr.parse_commit(sha, subject, body)

    def test_fix_bumps_patch(self) -> None:
        c = self._parse("fix(rules): reject empty domains")
        assert c is not None
        bump, next_ver = release_pr.compute_bump("0.2.1", [c])
        self.assertEqual((bump, next_ver), ("patch", "0.2.2"))

    def test_perf_with_scope_bumps_patch(self) -> None:
        c = self._parse("perf(core): avoid extra allocation on rule lookup")
        assert c is not None
        bump, next_ver = release_pr.compute_bump("0.2.1", [c])
        self.assertEqual((bump, next_ver), ("patch", "0.2.2"))

    def test_feat_bumps_minor(self) -> None:
        c = self._parse("feat: add block import preview")
        assert c is not None
        bump, next_ver = release_pr.compute_bump("0.2.1", [c])
        self.assertEqual((bump, next_ver), ("minor", "0.3.0"))

    def test_breaking_bang_and_footer_bump_minor_below_1_0(self) -> None:
        c_bang = self._parse("feat!: rename IPC status field")
        c_footer = self._parse(
            "fix(ipc): tighten protocol",
            body="Some details.\n\nBREAKING CHANGE: drops v1 handshake",
        )
        assert c_bang is not None and c_footer is not None
        self.assertTrue(c_bang["breaking"])
        self.assertTrue(c_footer["breaking"])
        self.assertEqual(release_pr.compute_bump("0.2.1", [c_bang]), ("minor", "0.3.0"))
        self.assertEqual(release_pr.compute_bump("0.2.1", [c_footer]), ("minor", "0.3.0"))

    def test_breaking_bang_and_footer_bump_major_at_or_above_1_0(self) -> None:
        c_bang = self._parse("feat!: remove legacy socket flag")
        c_footer = self._parse(
            "refactor(ipc): simplify envelope",
            body="BREAKING-CHANGE: envelope field renamed",
        )
        assert c_bang is not None and c_footer is not None
        self.assertEqual(release_pr.compute_bump("1.2.3", [c_bang]), ("major", "2.0.0"))
        self.assertEqual(release_pr.compute_bump("1.2.3", [c_footer]), ("major", "2.0.0"))

    def test_non_releasing_types_return_none(self) -> None:
        commits = [
            self._parse("docs: clarify setup"),
            self._parse("ci(release): cache gradle"),
            self._parse("chore: bump dev tooling"),
            self._parse("refactor: extract helper"),
            self._parse("test: add parser test"),
            self._parse("style: run fmt"),
            self._parse("build: update cargo profile"),
            self._parse("update notes without prefix"),
        ]
        parsed = [c for c in commits if c is not None]
        self.assertEqual(release_pr.compute_bump("0.2.1", parsed), ("none", "0.2.1"))

    def test_release_commits_and_merges_are_ignored(self) -> None:
        self.assertIsNone(self._parse("chore(release): prepare v0.2.1"))
        self.assertIsNone(self._parse("chore(release): prepare v0.2.1 (#49)"))
        self.assertIsNone(self._parse("Merge pull request #50 from user/branch"))

    def test_mixed_fix_and_feat_bumps_minor(self) -> None:
        c_fix = self._parse("fix(android): handle null intent")
        c_feat = self._parse("feat(gui): add schedule export")
        assert c_fix is not None and c_feat is not None
        self.assertEqual(
            release_pr.compute_bump("0.2.1", [c_fix, c_feat]),
            ("minor", "0.3.0"),
        )

    def test_android_changelog_truncates_cleanly_within_500_chars(self) -> None:
        long_desc = " ".join(["improvement"] * 18)
        entries = [
            self._parse(f"feat: {long_desc} item {i}", sha=f"{i:07d}abcdef")
            for i in range(10)
        ]
        cats = release_pr.categorize_commits([e for e in entries if e is not None])
        changelog = release_pr.build_android_changelog("0.3.0", cats)
        self.assertLessEqual(len(changelog), 500)
        self.assertTrue(changelog.startswith("Bastion v0.3.0 for Android (API 36)."))
        self.assertLessEqual(len(changelog + "\n"), 500)


class TestParseReleaseCommit(unittest.TestCase):
    def test_matches_exact_release_commit_with_and_without_pr_suffix(self) -> None:
        self.assertEqual(
            release_pr.parse_release_commit_tag("chore(release): prepare v0.3.0"),
            "v0.3.0",
        )
        self.assertEqual(
            release_pr.parse_release_commit_tag("chore(release): prepare v0.3.0 (#55)"),
            "v0.3.0",
        )
        self.assertEqual(
            release_pr.parse_release_commit_tag("chore(release): prepare v1.0.0\n\nBody text"),
            "v1.0.0",
        )

    def test_rejects_non_release_commits(self) -> None:
        self.assertEqual(release_pr.parse_release_commit_tag("feat: something"), "")
        self.assertEqual(
            release_pr.parse_release_commit_tag("chore(release): bump docs"), ""
        )
        self.assertEqual(
            release_pr.parse_release_commit_tag("chore(release): prepare v0.3.0 extra"),
            "",
        )
        self.assertEqual(
            release_pr.parse_release_commit_tag("note: chore(release): prepare v0.3.0"),
            "",
        )


class TestBumpEndToEnd(unittest.TestCase):
    def _copy_release_files(self, dest: pathlib.Path) -> None:
        rel_paths = [
            "Cargo.toml",
            "CHANGELOG.md",
            "README.md",
            "rust-toolchain.toml",
            "extension/package.json",
            "extension/build.mjs",
            "packaging/rpm/bastion.spec",
            "packaging/aur/PKGBUILD",
            "packaging/aur/.SRCINFO",
            "packaging/aur/bastion-bin/PKGBUILD",
            "packaging/aur/bastion-bin/.SRCINFO",
            "packaging/fdroid/app.bastion.mobile.yml",
            "android/app/build.gradle.kts",
            "android/build.gradle.kts",
            "android/settings.gradle.kts",
            "android/gradle/wrapper/gradle-wrapper.properties",
            "docs/android-fdroid.md",
            "docs/android-release.md",
            "fastlane/metadata/android/en-US/title.txt",
            "fastlane/metadata/android/en-US/short_description.txt",
            "fastlane/metadata/android/en-US/full_description.txt",
            "fastlane/metadata/android/en-US/changelogs/4.txt",
            "fastlane/metadata/android/en-US/images/icon.png",
            "fastlane/metadata/android/en-US/images/phoneScreenshots/.gitkeep",
        ]
        for rel in rel_paths:
            src = REPO_ROOT / rel
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(src.read_bytes())

    def test_bump_updates_all_pins_and_passes_validators(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_release_files(root)

            git_run(root, "init", "-b", "main")
            git_run(root, "add", ".")
            git_run(root, "commit", "-m", "chore(release): prepare v0.2.1")
            git_run(root, "tag", "v0.2.1")

            (root / "README.md").write_text(
                (root / "README.md").read_text(encoding="utf-8") + "\n",
                encoding="utf-8",
            )
            git_run(root, "add", "README.md")
            git_run(root, "commit", "-m", "feat(gui): add quick focus timer")
            git_run(root, "commit", "--allow-empty", "-m", "fix(android): preserve tile state")
            git_run(root, "commit", "--allow-empty", "-m", "perf(core): reduce allocations")

            analysis_proc = subprocess.run(
                ["python3", str(SCRIPT_PATH), "analyze", "--repo-root", str(root), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(analysis_proc.returncode, 0, analysis_proc.stderr)
            analysis = json.loads(analysis_proc.stdout)
            self.assertEqual(analysis["current_version"], "0.2.1")
            self.assertEqual(analysis["next_version"], "0.3.0")
            self.assertEqual(analysis["bump"], "minor")
            self.assertTrue(analysis["is_beta"])

            analysis_file = root / "analysis.json"
            analysis_file.write_text(analysis_proc.stdout, encoding="utf-8")

            bump_proc = subprocess.run(
                [
                    "python3",
                    str(SCRIPT_PATH),
                    "bump",
                    "--repo-root",
                    str(root),
                    "--version",
                    "0.3.0",
                    "--date",
                    "2027-01-15",
                    "--changelog-json",
                    str(analysis_file),
                    "--skip-cargo-lock",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bump_proc.returncode, 0, bump_proc.stderr)

            # Verify Cargo.toml, extension/package.json, and both manifests in extension/build.mjs.
            self.assertIn('version = "0.3.0"', (root / "Cargo.toml").read_text(encoding="utf-8"))
            self.assertIn('"version": "0.3.0"', (root / "extension/package.json").read_text(encoding="utf-8"))
            build_mjs = (root / "extension/build.mjs").read_text(encoding="utf-8")
            self.assertEqual(len(re.findall(r'version:\s*"0\.3\.0"', build_mjs)), 2)
            self.assertNotIn('version: "0.2.1"', build_mjs)

            # Verify RPM and AUR pins (and sha256sums preserved).
            self.assertIn("%global bastion_version 0.3.0", (root / "packaging/rpm/bastion.spec").read_text(encoding="utf-8"))
            self.assertIn("pkgver=0.3.0", (root / "packaging/aur/PKGBUILD").read_text(encoding="utf-8"))
            self.assertIn("pkgrel=1", (root / "packaging/aur/PKGBUILD").read_text(encoding="utf-8"))
            aur_srcinfo = (root / "packaging/aur/.SRCINFO").read_text(encoding="utf-8")
            self.assertIn("pkgver = 0.3.0", aur_srcinfo)
            self.assertIn("bastion-v0.3.0.tar.gz::https://github.com/dhaiiryar/bastion/archive/refs/tags/v0.3.0.tar.gz", aur_srcinfo)

            aur_bin_srcinfo = (root / "packaging/aur/bastion-bin/.SRCINFO").read_text(encoding="utf-8")
            self.assertIn("pkgver = 0.3.0", aur_bin_srcinfo)
            self.assertIn("bastion-v0.3.0-linux-x86_64.tar.gz", aur_bin_srcinfo)
            self.assertIn("bastion-v0.3.0-linux-aarch64.tar.gz", aur_bin_srcinfo)
            self.assertIn("sha256sums_x86_64 = SKIP", aur_bin_srcinfo)
            self.assertIn("sha256sums_aarch64 = SKIP", aur_bin_srcinfo)

            # Verify Android Gradle & F-Droid metadata & fastlane changelog.
            gradle = (root / "android/app/build.gradle.kts").read_text(encoding="utf-8")
            self.assertIn('versionName = "0.3.0"', gradle)
            self.assertIn("versionCode = 5", gradle)

            fdroid = (root / "packaging/fdroid/app.bastion.mobile.yml").read_text(encoding="utf-8")
            self.assertIn("versionName: 0.3.0", fdroid)
            self.assertIn("versionCode: 5", fdroid)
            self.assertIn("CurrentVersion: 0.3.0", fdroid)
            self.assertIn("CurrentVersionCode: 5", fdroid)
            self.assertIn("reflect v0.3.0 release prep (versionCode 5, versionName 0.3.0)", fdroid)

            fastlane_5 = root / "fastlane/metadata/android/en-US/changelogs/5.txt"
            self.assertTrue(fastlane_5.is_file())
            fl_text = fastlane_5.read_text(encoding="utf-8")
            self.assertTrue(fl_text.endswith("\n"))
            self.assertLessEqual(len(fl_text.strip()), 500)
            self.assertIn("Bastion v0.3.0 for Android", fl_text)

            # Verify CHANGELOG.md and README.md.
            changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
            self.assertIn("## [0.3.0] - 2027-01-15 (Beta)", changelog)
            self.assertIn("### Added", changelog)
            self.assertIn("### Fixed", changelog)
            self.assertIn("### Performance", changelog)
            self.assertIn("## [0.2.1] - 2027-01-01 (Beta)", changelog)
            self.assertIn("[Unreleased]: https://github.com/dhaiiryar/bastion/compare/v0.3.0...HEAD", changelog)
            self.assertIn("[0.3.0]: https://github.com/dhaiiryar/bastion/compare/v0.2.1...v0.3.0", changelog)

            readme = (root / "README.md").read_text(encoding="utf-8")
            self.assertIn("> **Beta:** v0.3.0 is currently a beta release.", readme)
            self.assertIn("bastion-extension-chrome-v0.3.0.zip", readme)
            self.assertIn("bastion-extension-firefox-v0.3.0.xpi", readme)
            self.assertIn("bastion-extension-firefox-android-v0.3.0.xpi", readme)
            self.assertIn("release.yml@refs/tags/v0.3.0", readme)

            # Verify existing repo validators pass on bumped copy.
            cv_proc = subprocess.run(
                [
                    "python3",
                    str(CHECK_VERSION),
                    "--repo-root",
                    str(root),
                    "--version",
                    "0.3.0",
                    "--current-tag",
                    "v0.3.0",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cv_proc.returncode, 0, cv_proc.stderr)

            fd_proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fd_proc.returncode, 0, fd_proc.stderr)

            # Verify idempotent re-run does not double-bump versionCode or duplicate CHANGELOG heading.
            rerun_proc = subprocess.run(
                [
                    "python3",
                    str(SCRIPT_PATH),
                    "bump",
                    "--repo-root",
                    str(root),
                    "--version",
                    "0.3.0",
                    "--date",
                    "2027-01-15",
                    "--changelog-json",
                    str(analysis_file),
                    "--skip-cargo-lock",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rerun_proc.returncode, 0, rerun_proc.stderr)
            self.assertIn("versionCode = 5", (root / "android/app/build.gradle.kts").read_text(encoding="utf-8"))
            self.assertEqual(
                (root / "CHANGELOG.md").read_text(encoding="utf-8").count("## [0.3.0]"),
                1,
            )

    def test_update_changelog_handles_backslashes_safely(self) -> None:
        changelog = (
            "# Changelog\n\n"
            "## [Unreleased]\n\n"
            "## [0.2.1] - 2027-01-01 (Beta)\n\n"
            "[Unreleased]: https://github.com/dhaiiryar/bastion/compare/v0.2.1...HEAD\n"
            "[0.2.1]: https://github.com/dhaiiryar/bastion/releases/tag/v0.2.1\n"
        )
        subject = r"fix(windows): handle C:\Users\foo and \d escapes"
        commit = release_pr.parse_commit("abcdef1234567890", subject, "")
        assert commit is not None
        cats = release_pr.categorize_commits([commit])
        updated = release_pr.update_changelog(
            changelog, "0.2.1", "0.2.2", "2027-01-20", cats
        )
        self.assertIn(r"Handle C:\Users\foo and \d escapes.", updated)
        self.assertIn("## [0.2.2] - 2027-01-20 (Beta)", updated)
        self.assertIn(
            "[Unreleased]: https://github.com/dhaiiryar/bastion/compare/v0.2.2...HEAD",
            updated,
        )
        self.assertIn(
            "[0.2.2]: https://github.com/dhaiiryar/bastion/compare/v0.2.1...v0.2.2",
            updated,
        )


if __name__ == "__main__":
    unittest.main()
