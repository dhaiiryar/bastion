#!/usr/bin/env python3
"""Verify flavor manifest/permission/resource isolation between standard and deviceOwner APKs."""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys

DEVICE_OWNER_PERM = "android.permission.BIND_DEVICE_ADMIN"
RECEIVER_NAME = "app.bastion.mobile.dpc.BastionDeviceAdminReceiver"
RECEIVER_SIMPLE = "BastionDeviceAdminReceiver"
GET_PROVISIONING_MODE = "android.app.action.GET_PROVISIONING_MODE"
ADMIN_POLICY_COMPLIANCE = "android.app.action.ADMIN_POLICY_COMPLIANCE"
DEVICE_ADMIN_RES = "xml/device_admin"


def find_aapt2() -> str:
    direct = shutil.which("aapt2")
    if direct:
        return direct
    sdk_root = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if sdk_root:
        candidates = sorted(pathlib.Path(sdk_root).glob("build-tools/*/aapt2"))
        if candidates:
            return str(candidates[-1])
    raise SystemExit("aapt2 not found on PATH or under ANDROID_HOME/build-tools")


def dump_apk_surface(aapt2: str, apk_path: pathlib.Path) -> tuple[str, str, str]:
    perms = subprocess.run(
        [aapt2, "dump", "permissions", str(apk_path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    manifest = subprocess.run(
        [aapt2, "dump", "xmltree", str(apk_path), "--file", "AndroidManifest.xml"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    resources = subprocess.run(
        [aapt2, "dump", "resources", str(apk_path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return perms, manifest, resources


def check_standard_text(perms: str, manifest: str, resources: str, label: str) -> list[str]:
    errors: list[str] = []
    combined = "\n".join((perms, manifest, resources))
    for forbidden in (
        DEVICE_OWNER_PERM,
        RECEIVER_SIMPLE,
        GET_PROVISIONING_MODE,
        ADMIN_POLICY_COMPLIANCE,
        DEVICE_ADMIN_RES,
    ):
        if forbidden in combined:
            errors.append(f"{label}: standard APK must NOT contain '{forbidden}'")
    return errors


def check_device_owner_text(perms: str, manifest: str, resources: str, label: str) -> list[str]:
    errors: list[str] = []
    combined_manifest = perms + "\n" + manifest
    for required in (DEVICE_OWNER_PERM, RECEIVER_NAME, GET_PROVISIONING_MODE, ADMIN_POLICY_COMPLIANCE):
        if required not in combined_manifest:
            errors.append(f"{label}: deviceOwner APK is missing required '{required}'")
    if DEVICE_ADMIN_RES not in resources:
        errors.append(f"{label}: deviceOwner APK is missing required resource '{DEVICE_ADMIN_RES}'")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--standard-apk", required=True, help="Path to standard release/debug APK.")
    parser.add_argument("--device-owner-apk", required=True, help="Path to deviceOwner release/debug APK.")
    args = parser.parse_args()

    std_apk = pathlib.Path(args.standard_apk)
    do_apk = pathlib.Path(args.device_owner_apk)
    if not std_apk.is_file():
        raise SystemExit(f"Missing standard APK: {std_apk}")
    if not do_apk.is_file():
        raise SystemExit(f"Missing deviceOwner APK: {do_apk}")

    aapt2 = find_aapt2()
    std_perms, std_manifest, std_resources = dump_apk_surface(aapt2, std_apk)
    do_perms, do_manifest, do_resources = dump_apk_surface(aapt2, do_apk)

    errors = check_standard_text(std_perms, std_manifest, std_resources, str(std_apk))
    errors.extend(check_device_owner_text(do_perms, do_manifest, do_resources, str(do_apk)))
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"PASS: {std_apk.name} excludes BIND_DEVICE_ADMIN, xml/device_admin, and DPC components; "
        f"{do_apk.name} includes receiver, xml/device_admin, and both Android 15/16 provisioning handlers."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
