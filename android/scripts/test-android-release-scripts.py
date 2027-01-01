#!/usr/bin/env python3
"""Tests for Android release, reproducibility, and alignment helper scripts."""

from __future__ import annotations

import base64
import os
import pathlib
import re
import stat
import struct
import subprocess
import tempfile
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECK_VERSION = REPO_ROOT / "android/scripts/check-version.py"
CHECK_ELF = REPO_ROOT / "android/scripts/check-elf-alignment.sh"
PREPARE_SIGNING = REPO_ROOT / "android/scripts/prepare-signing.sh"
BUILD_NATIVE = REPO_ROOT / "android/scripts/build-native.sh"
CHECK_FDROID = REPO_ROOT / "android/scripts/check-fdroid-metadata.py"
CHECK_FLAVORS = REPO_ROOT / "android/scripts/check-flavor-manifests.py"


def make_elf64_so(p_align: int) -> bytes:
    """Build a minimal valid 64-bit little-endian ELF shared object with one PT_LOAD."""
    ehdr_size = 64
    phdr_size = 56
    # Elf64_Ehdr
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,  # ET_DYN
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        0,  # e_entry
        ehdr_size,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        ehdr_size,  # e_ehsize
        phdr_size,  # e_phentsize
        1,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    # Elf64_Phdr (PT_LOAD = 1, PF_R|PF_X = 5)
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,  # p_type = PT_LOAD
        5,  # p_flags = R|X
        0,  # p_offset
        0,  # p_vaddr
        0,  # p_paddr
        0x100,  # p_filesz
        0x100,  # p_memsz
        p_align,  # p_align
    )
    return ehdr + phdr + b"\x00" * (0x100 - len(ehdr) - len(phdr))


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


def write_gradle(repo: pathlib.Path, version_name: str, version_code: int) -> None:
    gradle = repo / "android/app/build.gradle.kts"
    gradle.parent.mkdir(parents=True, exist_ok=True)
    gradle.write_text(
        f"""
android {{
    defaultConfig {{
        // versionCode = 999
        versionCode = {version_code}
        versionName = "{version_name}"
    }}
}}
""".lstrip(),
        encoding="utf-8",
    )


class TestCheckVersion(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self._tmp.name)
        git_run(self.repo, "init", "-b", "main")
        (self.repo / "README.md").write_text("init\n", encoding="utf-8")
        git_run(self.repo, "add", "README.md")
        git_run(self.repo, "commit", "-m", "init")
        git_run(self.repo, "tag", "v0.1.0")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_check(self, version: str, current_tag: str | None = None) -> subprocess.CompletedProcess[str]:
        cmd = [
            "python3",
            str(CHECK_VERSION),
            "--repo-root",
            str(self.repo),
            "--version",
            version,
        ]
        if current_tag:
            cmd.extend(["--current-tag", current_tag])
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def test_first_android_release_passes_when_prior_tag_has_no_android(self) -> None:
        write_gradle(self.repo, "0.2.0", 3)
        git_run(self.repo, "add", ".")
        git_run(self.repo, "commit", "-m", "add android")
        proc = self.run_check("0.2.0", "v0.2.0")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("no prior release tag", proc.stdout)

    def test_monotonic_bump_passes(self) -> None:
        write_gradle(self.repo, "0.2.0", 3)
        git_run(self.repo, "add", ".")
        git_run(self.repo, "commit", "-m", "v0.2.0")
        git_run(self.repo, "tag", "v0.2.0")

        write_gradle(self.repo, "0.2.1", 4)
        git_run(self.repo, "add", ".")
        git_run(self.repo, "commit", "-m", "v0.2.1")
        proc = self.run_check("0.2.1", "v0.2.1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("> v0.2.0 versionCode 3", proc.stdout)

    def test_equal_version_code_fails(self) -> None:
        write_gradle(self.repo, "0.2.0", 3)
        git_run(self.repo, "add", ".")
        git_run(self.repo, "commit", "-m", "v0.2.0")
        git_run(self.repo, "tag", "v0.2.0")

        write_gradle(self.repo, "0.3.0", 3)
        proc = self.run_check("0.3.0", "v0.3.0")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("strictly greater", proc.stderr)

    def test_regressed_version_code_fails(self) -> None:
        write_gradle(self.repo, "0.2.0", 5)
        git_run(self.repo, "add", ".")
        git_run(self.repo, "commit", "-m", "v0.2.0")
        git_run(self.repo, "tag", "v0.2.0")

        write_gradle(self.repo, "0.3.0", 4)
        proc = self.run_check("0.3.0", "v0.3.0")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("strictly greater", proc.stderr)

    def test_mismatched_version_name_fails(self) -> None:
        write_gradle(self.repo, "0.1.0-mvp", 2)
        proc = self.run_check("0.1.0", "v0.1.0")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("versionName '0.1.0-mvp' != '0.1.0'", proc.stderr)

    def test_zero_version_code_fails(self) -> None:
        write_gradle(self.repo, "0.2.0", 0)
        proc = self.run_check("0.2.0", "v0.2.0")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(">= 1", proc.stderr)


class TestElfAlignment(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_16kb_standalone_so_passes(self) -> None:
        so = self.tmp / "libok.so"
        so.write_bytes(make_elf64_so(0x4000))
        proc = subprocess.run([str(CHECK_ELF), str(so)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PASS:", proc.stdout)

    def test_4kb_standalone_so_fails(self) -> None:
        so = self.tmp / "libbad.so"
        so.write_bytes(make_elf64_so(0x1000))
        proc = subprocess.run([str(CHECK_ELF), str(so)], capture_output=True, text=True, check=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("0x1000", proc.stderr)

    def test_apk_with_16kb_so_passes(self) -> None:
        apk = self.tmp / "good.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("lib/arm64-v8a/libbastion_mobile_ffi.so", make_elf64_so(0x4000))
            zf.writestr("lib/x86_64/libbastion_mobile_ffi.so", make_elf64_so(0x10000))
        proc = subprocess.run([str(CHECK_ELF), str(apk)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("All 2 shared libraries", proc.stdout)

    def test_apk_with_mixed_alignment_fails_naming_bad_entry(self) -> None:
        apk = self.tmp / "mixed.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("lib/arm64-v8a/libgood.so", make_elf64_so(0x4000))
            zf.writestr("lib/arm64-v8a/libbad.so", make_elf64_so(0x1000))
        proc = subprocess.run([str(CHECK_ELF), str(apk)], capture_output=True, text=True, check=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("lib/arm64-v8a/libbad.so", proc.stderr)

    def test_apk_without_so_fails(self) -> None:
        apk = self.tmp / "empty.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"stub")
        proc = subprocess.run([str(CHECK_ELF), str(apk)], capture_output=True, text=True, check=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("no .so libraries", proc.stderr)

    def test_empty_apk_fails_even_when_valid_jnilibs_dir_is_also_passed(self) -> None:
        apk = self.tmp / "empty.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"stub")
        jni_dir = self.tmp / "jniLibs/arm64-v8a"
        jni_dir.mkdir(parents=True)
        (jni_dir / "libgood.so").write_bytes(make_elf64_so(0x4000))
        proc = subprocess.run(
            [str(CHECK_ELF), str(apk), str(self.tmp / "jniLibs")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("no .so libraries", proc.stderr)

    def test_corrupt_apk_fails_even_when_valid_jnilibs_dir_is_also_passed(self) -> None:
        apk = self.tmp / "corrupt.apk"
        apk.write_bytes(b"not a valid zip archive")
        jni_dir = self.tmp / "jniLibs/arm64-v8a"
        jni_dir.mkdir(parents=True)
        (jni_dir / "libgood.so").write_bytes(make_elf64_so(0x4000))
        proc = subprocess.run(
            [str(CHECK_ELF), str(apk), str(self.tmp / "jniLibs")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)

    def _write_page_aligned_apk(self, dest: pathlib.Path, entries: list[tuple[str, bytes]]) -> None:
        page = 16384
        with zipfile.ZipFile(dest, "w") as zf:
            for name, payload in entries:
                info = zipfile.ZipInfo(name)
                info.compress_type = zipfile.ZIP_STORED
                header_len = 30 + len(name.encode("utf-8"))
                current_pos = zf.fp.tell()
                data_start = current_pos + header_len
                rem = data_start % page
                if rem != 0:
                    pad_len = page - rem
                    if pad_len < 4:
                        pad_len += page
                    # ZIP extra field header: 2-byte ID (0xD935 Android zipalign) + 2-byte length.
                    info.extra = struct.pack("<HH", 0xD935, pad_len - 4) + (b"\x00" * (pad_len - 4))
                zf.writestr(info, payload)

    def test_zip_align_flag_passes_for_stored_16kb_aligned_apk_so(self) -> None:
        apk = self.tmp / "aligned.apk"
        self._write_page_aligned_apk(
            apk,
            [
                ("lib/arm64-v8a/libbastion_mobile_ffi.so", make_elf64_so(0x4000)),
                ("lib/x86_64/libbastion_mobile_ffi.so", make_elf64_so(0x4000)),
            ],
        )
        proc = subprocess.run(
            [str(CHECK_ELF), "--check-zip-align", str(apk)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ZIP-PASS:", proc.stdout)

    def test_zip_align_flag_rejects_unaligned_and_compressed_apk_so(self) -> None:
        unaligned = self.tmp / "unaligned.apk"
        with zipfile.ZipFile(unaligned, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("lib/arm64-v8a/libbastion_mobile_ffi.so", make_elf64_so(0x4000))
        proc_unaligned = subprocess.run(
            [str(CHECK_ELF), "--check-zip-align", str(unaligned)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_unaligned.returncode, 0)
        self.assertIn("not 16 KB aligned", proc_unaligned.stderr)

        compressed = self.tmp / "compressed.apk"
        with zipfile.ZipFile(compressed, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("lib/arm64-v8a/libbastion_mobile_ffi.so", make_elf64_so(0x4000))
        proc_compressed = subprocess.run(
            [str(CHECK_ELF), "--check-zip-align", str(compressed)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_compressed.returncode, 0)
        self.assertIn("compressed", proc_compressed.stderr)


class TestPrepareSigning(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def base_env(self) -> dict[str, str]:
        env = os.environ.copy()
        for key in (
            "BASTION_KEYSTORE_BASE64",
            "BASTION_KEYSTORE_PASSWORD",
            "BASTION_KEY_ALIAS",
            "BASTION_KEY_PASSWORD",
            "GITHUB_OUTPUT",
        ):
            env.pop(key, None)
        return env

    def test_zero_secrets_falls_back_unsigned(self) -> None:
        out_dir = self.tmp / "signing-none"
        proc = subprocess.run(
            [str(PREPARE_SIGNING), "--out-dir", str(out_dir)],
            env=self.base_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("signed=false", proc.stdout)
        self.assertFalse(out_dir.exists())

    def test_partial_secrets_fail_listing_missing_names_without_values(self) -> None:
        env = self.base_env()
        secret_sentinel = "super-secret-value-never-print"
        env["BASTION_KEYSTORE_PASSWORD"] = secret_sentinel
        proc = subprocess.run(
            [str(PREPARE_SIGNING), "--out-dir", str(self.tmp / "partial")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("BASTION_KEYSTORE_BASE64", proc.stderr)
        self.assertIn("BASTION_KEY_ALIAS", proc.stderr)
        self.assertIn("BASTION_KEY_PASSWORD", proc.stderr)
        self.assertNotIn(secret_sentinel, proc.stdout + proc.stderr)

    def test_all_four_secrets_decode_with_0600_mode(self) -> None:
        raw_bytes = b"disposable-keystore-fixture-bytes"
        env = self.base_env()
        env["BASTION_KEYSTORE_BASE64"] = base64.b64encode(raw_bytes).decode("ascii")
        env["BASTION_KEYSTORE_PASSWORD"] = "fixture-store-pass"
        env["BASTION_KEY_ALIAS"] = "fixture-alias"
        env["BASTION_KEY_PASSWORD"] = "fixture-key-pass"
        gh_out = self.tmp / "gh_output.txt"
        env["GITHUB_OUTPUT"] = str(gh_out)
        out_dir = self.tmp / "signing-ok"

        proc = subprocess.run(
            [str(PREPARE_SIGNING), "--out-dir", str(out_dir)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("signed=true", proc.stdout)
        self.assertIn("signed=true", gh_out.read_text(encoding="utf-8"))
        ks = out_dir / "bastion-release.jks"
        self.assertEqual(ks.read_bytes(), raw_bytes)
        mode = stat.S_IMODE(ks.stat().st_mode)
        self.assertEqual(mode, 0o600)
        combined = proc.stdout + proc.stderr
        self.assertNotIn("fixture-store-pass", combined)
        self.assertNotIn("fixture-key-pass", combined)
        self.assertNotIn(env["BASTION_KEYSTORE_BASE64"], combined)

    def test_invalid_base64_fails(self) -> None:
        env = self.base_env()
        env["BASTION_KEYSTORE_BASE64"] = "!!!not-base64!!!"
        env["BASTION_KEYSTORE_PASSWORD"] = "p"
        env["BASTION_KEY_ALIAS"] = "a"
        env["BASTION_KEY_PASSWORD"] = "kp"
        proc = subprocess.run(
            [str(PREPARE_SIGNING), "--out-dir", str(self.tmp / "bad-b64")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("valid base64", proc.stderr)


class TestBuildNativeScript(unittest.TestCase):
    def test_remap_path_prefix_locked_and_ndk_resolution_with_spaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir) / "repo with spaces"
            scripts_dir = root / "android/scripts"
            scripts_dir.mkdir(parents=True)
            copied_script = scripts_dir / "build-native.sh"
            copied_script.write_bytes(BUILD_NATIVE.read_bytes())
            os.chmod(copied_script, 0o755)
            gradle = root / "android/app/build.gradle.kts"
            gradle.parent.mkdir(parents=True)
            gradle.write_text('android {\n    ndkVersion = "29.0.14206865"\n}\n', encoding="utf-8")

            sdk_ndk = pathlib.Path(tmpdir) / "sdk/ndk/29.0.14206865"
            sdk_ndk.mkdir(parents=True)
            stub_bin = pathlib.Path(tmpdir) / "bin"
            stub_bin.mkdir()
            capture = pathlib.Path(tmpdir) / "capture.txt"

            cargo_stub = stub_bin / "cargo"
            cargo_stub.write_text(
                f"""#!/usr/bin/env python3
import os, pathlib, sys
with open({str(capture)!r}, "a", encoding="utf-8") as f:
    f.write("ARGS=" + " ".join(sys.argv[1:]) + "\\n")
    f.write("ENCODED=" + repr(os.environ.get("CARGO_ENCODED_RUSTFLAGS", "")) + "\\n")
    f.write("RUSTFLAGS=" + repr(os.environ.get("RUSTFLAGS", None)) + "\\n")
    f.write("NDK=" + os.environ.get("ANDROID_NDK_HOME", "") + "\\n")
jni = pathlib.Path({str(root / "android/app/src/main/jniLibs")!r})
for abi in ("arm64-v8a", "x86_64"):
    d = jni / abi
    d.mkdir(parents=True, exist_ok=True)
    (d / "libbastion_mobile_ffi.so").write_bytes(b"stub")
""",
                encoding="utf-8",
            )
            os.chmod(cargo_stub, 0o755)

            rustc_stub = stub_bin / "rustc"
            rustc_stub.write_text(
                "#!/bin/sh\necho '/fake/sysroot'\n",
                encoding="utf-8",
            )
            os.chmod(rustc_stub, 0o755)

            env = os.environ.copy()
            env["PATH"] = f"{stub_bin}:{env['PATH']}"
            env["ANDROID_HOME"] = str(pathlib.Path(tmpdir) / "sdk")
            env.pop("ANDROID_NDK_HOME", None)
            env["CARGO_HOME"] = str(pathlib.Path(tmpdir) / "cargo home")
            env["RUSTUP_HOME"] = str(pathlib.Path(tmpdir) / "rustup home")
            env["RUSTFLAGS"] = "-C opt-level=2"

            proc = subprocess.run(
                ["bash", str(copied_script)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            text = capture.read_text(encoding="utf-8")
            self.assertIn("build --release --locked -p bastion-mobile-ffi", text)
            self.assertIn("run --locked", text)
            self.assertIn(f"NDK={sdk_ndk}", text)
            self.assertIn("RUSTFLAGS=None", text)
            self.assertIn(f"--remap-path-prefix={root}=/workspace", text)
            self.assertIn(f"--remap-path-prefix={env['CARGO_HOME']}=/cargo", text)
            self.assertIn(f"--remap-path-prefix={env['RUSTUP_HOME']}=/rustup", text)
            self.assertIn("-C\\x1fopt-level=2", text)
            self.assertIn("--remap-path-prefix=/fake/sysroot=/rustc-sysroot", text)


class TestStaticRepoContracts(unittest.TestCase):
    def test_rust_toolchain_and_gradle_pinning(self) -> None:
        toolchain = (REPO_ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
        self.assertNotIn('channel = "stable"', toolchain)
        self.assertRegex(toolchain, r'channel\s*=\s*"1\.(9[0-9]|[1-9][0-9]{2})\.\d+"')

        gradle = (REPO_ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn('ndkVersion = "29.0.14206865"', gradle)
        self.assertIn("includeInApk = false", gradle)
        self.assertIn("includeInBundle = false", gradle)
        self.assertIn("useLegacyPackaging = false", gradle)
        self.assertIn("isMinifyEnabled = false", gradle)
        self.assertIn("JNA", gradle)
        self.assertIn("UniFFI", gradle)

    def test_workflows_contain_required_android_jobs_and_secrets(self) -> None:
        import re

        toolchain = (REPO_ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
        match = re.search(r'channel\s*=\s*"([^"]+)"', toolchain)
        self.assertIsNotNone(match)
        pinned_rust = match.group(1)

        ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("dtolnay/rust-toolchain@stable", ci)
        self.assertIn(f"toolchain: {pinned_rust}", ci)
        self.assertNotIn('yes | "$SDK_ROOT', ci)
        self.assertIn('{ yes || true; } | "$SDK_ROOT', ci)
        self.assertIn("android:", ci)
        self.assertIn("testStandardDebugUnitTest", ci)
        self.assertIn("testDeviceOwnerDebugUnitTest", ci)
        self.assertIn("lintStandardDebug", ci)
        self.assertIn("lintDeviceOwnerDebug", ci)
        self.assertIn("assembleStandardRelease", ci)
        self.assertIn("assembleDeviceOwnerRelease", ci)
        self.assertIn("check-flavor-manifests.py", ci)
        self.assertIn("check-elf-alignment.sh", ci)
        self.assertIn("build-native.sh", ci)
        self.assertIn("gradle/actions/setup-gradle", ci)
        self.assertIn("Swatinem/rust-cache", ci)

        release = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertNotIn("dtolnay/rust-toolchain@stable", release)
        self.assertIn(f"toolchain: {pinned_rust}", release)
        self.assertNotIn('yes | "$SDK_ROOT', release)
        self.assertIn('{ yes || true; } | "$SDK_ROOT', release)
        self.assertIn("fetch-depth: 0", release)
        self.assertIn("check-version.py", release)
        self.assertIn("build-android:", release)
        self.assertIn("bundleStandardRelease", release)
        self.assertIn("assembleDeviceOwnerRelease", release)
        self.assertIn("check-flavor-manifests.py", release)
        self.assertIn("prepare-signing.sh", release)
        self.assertIn("check-elf-alignment.sh", release)
        self.assertIn("dist/*.apk", release)
        self.assertIn("dist/*.aab", release)
        for secret_name in (
            "BASTION_KEYSTORE_BASE64",
            "BASTION_KEYSTORE_PASSWORD",
            "BASTION_KEY_ALIAS",
            "BASTION_KEY_PASSWORD",
        ):
            self.assertIn(secret_name, release)


class TestFdroidMetadata(unittest.TestCase):
    def _current_version_code(self) -> int:
        gradle = (REPO_ROOT / "android/app/build.gradle.kts").read_text(encoding="utf-8")
        match = re.search(r"\bversionCode\s*=\s*(\d+)\b", gradle)
        self.assertIsNotNone(match, "missing versionCode in android/app/build.gradle.kts")
        return int(match.group(1))

    def _copy_minimal_repo(self, dest: pathlib.Path) -> None:
        version_code = self._current_version_code()
        rel_paths = [
            "rust-toolchain.toml",
            "android/app/build.gradle.kts",
            "android/build.gradle.kts",
            "android/settings.gradle.kts",
            "android/gradle/wrapper/gradle-wrapper.properties",
            "packaging/fdroid/app.bastion.mobile.yml",
            "docs/android-fdroid.md",
            "docs/android-release.md",
            "README.md",
            "fastlane/metadata/android/en-US/title.txt",
            "fastlane/metadata/android/en-US/short_description.txt",
            "fastlane/metadata/android/en-US/full_description.txt",
            f"fastlane/metadata/android/en-US/changelogs/{version_code}.txt",
            "fastlane/metadata/android/en-US/images/icon.png",
            "fastlane/metadata/android/en-US/images/phoneScreenshots/.gitkeep",
        ]
        for rel in rel_paths:
            src = REPO_ROOT / rel
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(src.read_bytes())

    def test_repo_fdroid_metadata_passes(self) -> None:
        proc = subprocess.run(
            ["python3", str(CHECK_FDROID), "--repo-root", str(REPO_ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PASS:", proc.stdout)

    def test_rejects_proprietary_sdk_in_gradle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_minimal_repo(root)
            gradle = root / "android/app/build.gradle.kts"
            gradle.write_text(
                gradle.read_text(encoding="utf-8")
                + '\ndependencies { implementation("com.google.firebase:firebase-analytics:22.0.0") }\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("proprietary SDK", proc.stderr)

    def test_rejects_over_limit_fastlane_title_and_wrong_icon_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_minimal_repo(root)
            (root / "fastlane/metadata/android/en-US/title.txt").write_text(
                "A" * 31 + "\n", encoding="utf-8"
            )
            proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("exceeds 30 chars", proc.stderr)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_minimal_repo(root)
            bad_png = (
                b"\x89PNG\r\n\x1a\n"
                + struct.pack(">I", 13)
                + b"IHDR"
                + struct.pack(">II", 256, 256)
                + b"\x08\x06\x00\x00\x00"
            )
            (root / "fastlane/metadata/android/en-US/images/icon.png").write_bytes(bad_png)
            proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("512x512", proc.stderr)

    def test_rejects_proprietary_sdk_in_sibling_gradle_files(self) -> None:
        for rel, snippet in (
            (
                "android/build.gradle.kts",
                '\nbuildscript { dependencies { classpath("com.google.gms:google-services:4.4.2") } }\n',
            ),
            (
                "android/settings.gradle.kts",
                '\n// com.google.firebase check ignored\ninclude(":firebase-helper")\n',
            ),
        ):
            with tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                self._copy_minimal_repo(root)
                target = root / rel
                target.write_text(target.read_text(encoding="utf-8") + snippet, encoding="utf-8")
                proc = subprocess.run(
                    ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{rel} unexpectedly passed")
                self.assertIn("proprietary SDK", proc.stderr)

    def test_rejects_placeholder_adi_registration_and_allows_real_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_minimal_repo(root)
            adi = root / "android/app/src/main/assets/adi-registration.properties"
            adi.parent.mkdir(parents=True, exist_ok=True)
            adi.write_text("registrationToken=PLACEHOLDER_VALUE\n", encoding="utf-8")
            proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("placeholder token", proc.stderr)

            adi.write_text("registrationToken=9f3a2c8e1b4d70a6e2c15f8b\n", encoding="utf-8")
            ok_proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

    def test_rejects_mismatched_changelog_version_code_and_offline_flag_loss(self) -> None:
        version_code = self._current_version_code()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_minimal_repo(root)
            (root / f"fastlane/metadata/android/en-US/changelogs/{version_code}.txt").unlink()
            proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(f"changelog for versionCode {version_code}", proc.stderr)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_minimal_repo(root)
            recipe = root / "packaging/fdroid/app.bastion.mobile.yml"
            recipe.write_text(
                recipe.read_text(encoding="utf-8").replace(
                    "./gradlew --no-daemon :app:assembleStandardRelease",
                    "./gradlew --no-daemon --offline :app:assembleStandardRelease",
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("--offline", proc.stderr)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            self._copy_minimal_repo(root)
            recipe = root / "packaging/fdroid/app.bastion.mobile.yml"
            recipe.write_text(
                recipe.read_text(encoding="utf-8").replace("CARGO_NET_OFFLINE=true", ""),
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["python3", str(CHECK_FDROID), "--repo-root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("CARGO_NET_OFFLINE=true", proc.stderr)


class TestFlavorManifestChecker(unittest.TestCase):
    def test_manifest_isolation_text_checks(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("check_flavor_manifests", CHECK_FLAVORS)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        self.assertEqual(mod.check_standard_text("package: app.bastion.mobile\n", "manifest clean", "resources clean", "std"), [])
        bad_std = mod.check_standard_text(
            "uses-permission: name='android.permission.BIND_DEVICE_ADMIN'",
            "BastionDeviceAdminReceiver",
            "resource 0x7f0c0001 xml/device_admin",
            "std",
        )
        self.assertTrue(any("BIND_DEVICE_ADMIN" in e for e in bad_std))
        self.assertTrue(any("BastionDeviceAdminReceiver" in e for e in bad_std))
        self.assertTrue(any("xml/device_admin" in e for e in bad_std))

        valid_do_manifest = "\n".join(
            [
                "android.permission.BIND_DEVICE_ADMIN",
                "app.bastion.mobile.dpc.BastionDeviceAdminReceiver",
                "android.app.action.GET_PROVISIONING_MODE",
                "android.app.action.ADMIN_POLICY_COMPLIANCE",
            ]
        )
        self.assertEqual(mod.check_device_owner_text("", valid_do_manifest, "resource 0x7f0c0001 xml/device_admin", "do"), [])
        missing_do = mod.check_device_owner_text("", "android.permission.BIND_DEVICE_ADMIN", "", "do")
        self.assertEqual(len(missing_do), 4)


if __name__ == "__main__":
    unittest.main()
