#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

WORK_DIR=$(mktemp -d)
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

pass() {
    printf 'PASS: %s\n' "$*"
}

assert_file_contains() {
    file="$1"
    needle="$2"
    if ! grep -Fq -- "$needle" "$file"; then
        fail "expected '$needle' in $file"
    fi
}

parse_cargo_version() {
    awk '
        /^\[workspace\.package\]/ { in_ws=1; next }
        /^\[/ { in_ws=0 }
        in_ws && /^[[:space:]]*version[[:space:]]*=/ {
            sub(/^[^"]*"/, "")
            sub(/".*$/, "")
            print
            exit
        }
    ' "$REPO_ROOT/Cargo.toml"
}

echo "=== 1. Shell script syntax checks (sh -n) ==="
for script in \
    packaging/install.sh \
    packaging/deb/build-deb.sh \
    packaging/rpm/build-rpm.sh \
    packaging/scripts/build-tarball.sh \
    packaging/scripts/prerm \
    packaging/scripts/postinst \
    packaging/scripts/postrm \
    packaging/aur/bastion.install \
    packaging/aur/bastion-bin/bastion.install \
    packaging/tests/test-packaging.sh
do
    [ -f "$REPO_ROOT/$script" ] || fail "missing shell script: $script"
    sh -n "$REPO_ROOT/$script" || fail "sh -n failed for $script"
done
for exec_script in \
    packaging/install.sh \
    packaging/deb/build-deb.sh \
    packaging/rpm/build-rpm.sh \
    packaging/scripts/build-tarball.sh \
    packaging/scripts/prerm \
    packaging/scripts/postinst \
    packaging/scripts/postrm \
    packaging/tests/test-packaging.sh
do
    [ -x "$REPO_ROOT/$exec_script" ] || fail "script is not executable: $exec_script"
done
pass "All packaging shell scripts pass sh -n and executable checks"

echo "=== 2. Version consistency checks ==="
command -v python3 >/dev/null 2>&1 || fail "python3 is required for manifest and metadata validation"

CARGO_VER=$(parse_cargo_version)
[ -n "$CARGO_VER" ] || fail "failed to parse [workspace.package].version from Cargo.toml"

EXT_VER=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$REPO_ROOT/extension/package.json")
[ "$EXT_VER" = "$CARGO_VER" ] || fail "extension/package.json version '$EXT_VER' != Cargo.toml '$CARGO_VER'"

RPM_VER=$(awk '/%global[[:space:]]+bastion_version[[:space:]]+/ { sub(/^.*%global[[:space:]]+bastion_version[[:space:]]+/, ""); sub(/[[:space:]]*\}.*$/, ""); print; exit }' "$REPO_ROOT/packaging/rpm/bastion.spec")
[ "$RPM_VER" = "$CARGO_VER" ] || fail "packaging/rpm/bastion.spec bastion_version '$RPM_VER' != Cargo.toml '$CARGO_VER'"

AUR_VER=$(awk -F= '/^pkgver=/ { print $2; exit }' "$REPO_ROOT/packaging/aur/PKGBUILD")
[ "$AUR_VER" = "$CARGO_VER" ] || fail "packaging/aur/PKGBUILD pkgver '$AUR_VER' != Cargo.toml '$CARGO_VER'"

AUR_SRCINFO_VER=$(awk -F= '/^[[:space:]]*pkgver[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' "$REPO_ROOT/packaging/aur/.SRCINFO")
[ "$AUR_SRCINFO_VER" = "$CARGO_VER" ] || fail "packaging/aur/.SRCINFO pkgver '$AUR_SRCINFO_VER' != Cargo.toml '$CARGO_VER'"

AUR_BIN_VER=$(awk -F= '/^pkgver=/ { print $2; exit }' "$REPO_ROOT/packaging/aur/bastion-bin/PKGBUILD")
[ "$AUR_BIN_VER" = "$CARGO_VER" ] || fail "packaging/aur/bastion-bin/PKGBUILD pkgver '$AUR_BIN_VER' != Cargo.toml '$CARGO_VER'"

AUR_BIN_SRCINFO_VER=$(awk -F= '/^[[:space:]]*pkgver[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' "$REPO_ROOT/packaging/aur/bastion-bin/.SRCINFO")
[ "$AUR_BIN_SRCINFO_VER" = "$CARGO_VER" ] || fail "packaging/aur/bastion-bin/.SRCINFO pkgver '$AUR_BIN_SRCINFO_VER' != Cargo.toml '$CARGO_VER'"

pass "Version '$CARGO_VER' is consistent across Cargo.toml, extension, RPM spec, and AUR files"

echo "=== 3. NMH JSON, desktop entry, and SVG validation ==="
python3 - "$REPO_ROOT" <<'PY'
import json
import os
import sys
import xml.etree.ElementTree as ET

root = sys.argv[1]

chrome_path = os.path.join(root, "packaging/nmh/com.bastion.nmh.chromium.json")
with open(chrome_path, "r", encoding="utf-8") as f:
    chrome = json.load(f)
assert chrome.get("name") == "com.bastion.nmh", f"unexpected chromium NMH name: {chrome.get('name')}"
assert chrome.get("path") == "/usr/bin/bastion-nmh", f"unexpected chromium NMH path: {chrome.get('path')}"
origins = chrome.get("allowed_origins", [])
assert "chrome-extension://bahldbmnikijppohkddifjndcknjmdol/" in origins, f"missing expected extension origin in {origins}"

firefox_path = os.path.join(root, "packaging/nmh/com.bastion.nmh.firefox.json")
with open(firefox_path, "r", encoding="utf-8") as f:
    firefox = json.load(f)
assert firefox.get("name") == "com.bastion.nmh", f"unexpected firefox NMH name: {firefox.get('name')}"
assert firefox.get("path") == "/usr/bin/bastion-nmh", f"unexpected firefox NMH path: {firefox.get('path')}"
exts = firefox.get("allowed_extensions", [])
assert "bastion@bastion.local" in exts, f"missing expected firefox extension ID in {exts}"

svg_path = os.path.join(root, "packaging/desktop/bastion.svg")
tree = ET.parse(svg_path)
tag = tree.getroot().tag
assert tag == "svg" or tag.endswith("}svg"), f"unexpected SVG root tag: {tag}"
PY

DESKTOP_FILE="$REPO_ROOT/packaging/desktop/bastion.desktop"
assert_file_contains "$DESKTOP_FILE" "[Desktop Entry]"
assert_file_contains "$DESKTOP_FILE" "Exec=/usr/bin/bastion-gui"
assert_file_contains "$DESKTOP_FILE" "Icon=bastion"
assert_file_contains "$DESKTOP_FILE" "StartupWMClass=bastion"
pass "NMH JSON manifests, bastion.desktop, and bastion.svg are valid"

echo "=== 4. install.sh --dry-run OS/arch detection matrix ==="
run_install_matrix_case() {
    case_name="$1"
    os_id="$2"
    os_id_like="$3"
    arch="$4"
    expected_method="$5"
    expected_artifact="$6"
    expected_extra="$7"

    os_file="$WORK_DIR/os-release-${case_name}"
    printf 'ID=%s\n' "$os_id" > "$os_file"
    if [ -n "$os_id_like" ]; then
        printf 'ID_LIKE=%s\n' "$os_id_like" >> "$os_file"
    fi

    out_file="$WORK_DIR/install-dry-${case_name}.out"
    "$REPO_ROOT/packaging/install.sh" \
        --dry-run \
        --version v0.1.0 \
        --os-release "$os_file" \
        --arch "$arch" > "$out_file"

    assert_file_contains "$out_file" "Resolved method: $expected_method"
    assert_file_contains "$out_file" "$expected_artifact"
    if [ -n "$expected_extra" ]; then
        assert_file_contains "$out_file" "$expected_extra"
    fi
}

run_install_matrix_case "ubuntu" "ubuntu" "debian" "x86_64" "deb" "bastion_0.1.0_amd64.deb" ""
run_install_matrix_case "debian" "debian" "" "aarch64" "deb" "bastion_0.1.0_arm64.deb" ""
run_install_matrix_case "fedora" "fedora" "" "x86_64" "rpm" "bastion-0.1.0-1.x86_64.rpm" ""
run_install_matrix_case "opensuse" "opensuse-tumbleweed" '"opensuse suse"' "x86_64" "rpm" "bastion-0.1.0-1.x86_64.rpm" ""
run_install_matrix_case "arch" "arch" "" "x86_64" "tarball" "bastion-v0.1.0-linux-x86_64.tar.gz" "AUR"
run_install_matrix_case "void" "void" "" "aarch64" "tarball" "bastion-v0.1.0-linux-aarch64.tar.gz" ""
pass "install.sh --dry-run matrix passed for Ubuntu, Debian, Fedora, openSUSE, Arch, and unknown Linux"

echo "=== 5. Lock-guard behavior (install.sh --uninstall --dry-run and prerm) ==="
STUB_LOCKED="$WORK_DIR/bastiond-locked"
cat <<'EOF' > "$STUB_LOCKED"
#!/bin/sh
[ "${1:-}" = "--check-locks" ] || exit 2
exit 1
EOF
chmod 0755 "$STUB_LOCKED"

STUB_UNLOCKED="$WORK_DIR/bastiond-unlocked"
cat <<'EOF' > "$STUB_UNLOCKED"
#!/bin/sh
[ "${1:-}" = "--check-locks" ] || exit 2
exit 0
EOF
chmod 0755 "$STUB_UNLOCKED"

if BASTIOND_BIN="$STUB_LOCKED" "$REPO_ROOT/packaging/install.sh" --uninstall --dry-run >/dev/null 2>&1; then
    fail "install.sh --uninstall --dry-run succeeded despite --check-locks failing"
fi

if BASTIOND_BIN="$WORK_DIR/nonexistent" "$REPO_ROOT/packaging/install.sh" --uninstall --dry-run >/dev/null 2>&1; then
    fail "install.sh --uninstall --dry-run succeeded despite non-executable BASTIOND_BIN"
fi

UNINSTALL_OK_OUT="$WORK_DIR/uninstall-ok.out"
BASTIOND_BIN="$STUB_UNLOCKED" "$REPO_ROOT/packaging/install.sh" --uninstall --dry-run > "$UNINSTALL_OK_OUT"
assert_file_contains "$UNINSTALL_OK_OUT" "Lock check: passed"

if BASTIOND_BIN="$STUB_LOCKED" "$REPO_ROOT/packaging/scripts/prerm" remove >/dev/null 2>&1; then
    fail "prerm remove succeeded despite --check-locks failing"
fi
BASTIOND_BIN="$STUB_UNLOCKED" "$REPO_ROOT/packaging/scripts/prerm" remove >/dev/null 2>&1 \
    || fail "prerm remove failed when --check-locks returned 0"
pass "Lock guards fail closed when bastiond --check-locks returns non-zero and succeed when 0"

echo "=== 6. Build and inspect .deb package ==="
if [ ! -d "$REPO_ROOT/extension/dist/chrome" ] || [ ! -d "$REPO_ROOT/extension/dist/firefox" ]; then
    fail "extension/dist/chrome and extension/dist/firefox are missing; run 'cd extension && pnpm install --frozen-lockfile && pnpm run build' first"
fi

DUMMY_BIN_DIR="$WORK_DIR/dummy-bin"
mkdir -p "$DUMMY_BIN_DIR"
for bin in bastiond bastionctl bastion-nmh bastion-gui libpam_bastion.so; do
    printf '#!/bin/sh\nexit 0\n' > "$DUMMY_BIN_DIR/$bin"
    chmod 0755 "$DUMMY_BIN_DIR/$bin"
done

MACOS_DRY_OUT="$WORK_DIR/macos-install-dry-run.out"
"$REPO_ROOT/packaging/macos/install-macos.sh" \
    --dry-run \
    --bin-dir "$DUMMY_BIN_DIR" \
    --extension-dir "$REPO_ROOT/extension/dist" > "$MACOS_DRY_OUT"
for browser in chrome firefox; do
    [ -f "$REPO_ROOT/extension/dist/${browser}/manifest.json" ] \
        || fail "missing built ${browser} extension manifest"
    assert_file_contains "$MACOS_DRY_OUT" "/Library/Application Support/Bastion/extension/${browser}"
done
if "$REPO_ROOT/packaging/macos/install-macos.sh" \
    --dry-run \
    --bin-dir "$DUMMY_BIN_DIR" \
    --extension-dir "$WORK_DIR/no-extension" >/dev/null 2>&1; then
    fail "install-macos.sh accepted a missing extension distribution"
fi
pass "macOS installer dry-run copies Chrome and Firefox extension assets to the support directory"

DEB_OUT_DIR="$WORK_DIR/deb-out"
"$REPO_ROOT/packaging/deb/build-deb.sh" \
    --version "$CARGO_VER" \
    --arch amd64 \
    --bin-dir "$DUMMY_BIN_DIR" \
    --extension-dir "$REPO_ROOT/extension/dist" \
    --out-dir "$DEB_OUT_DIR"

DEB_FILE="$DEB_OUT_DIR/bastion_${CARGO_VER}_amd64.deb"
[ -f "$DEB_FILE" ] || fail "expected .deb package not created: $DEB_FILE"

DEB_INFO="$WORK_DIR/deb-info.txt"
dpkg-deb --info "$DEB_FILE" > "$DEB_INFO"
assert_file_contains "$DEB_INFO" "Package: bastion"
assert_file_contains "$DEB_INFO" "Version: $CARGO_VER"
assert_file_contains "$DEB_INFO" "Architecture: amd64"

DEB_CONTENTS="$WORK_DIR/deb-contents.txt"
dpkg-deb --contents "$DEB_FILE" > "$DEB_CONTENTS"
for expected_path in \
    "./usr/bin/bastiond" \
    "./usr/bin/bastionctl" \
    "./usr/bin/bastion-nmh" \
    "./usr/bin/bastion-gui" \
    "./usr/lib/x86_64-linux-gnu/security/pam_bastion.so" \
    "./usr/lib/systemd/system/bastiond.service" \
    "./usr/share/applications/bastion.desktop" \
    "./usr/share/icons/hicolor/scalable/apps/bastion.svg" \
    "./usr/share/doc/bastion/pam/bastion.conf" \
    "./usr/share/bastion/nmh/com.bastion.nmh.chromium.json" \
    "./usr/share/bastion/nmh/com.bastion.nmh.firefox.json" \
    "./usr/share/bastion/extension/chrome/manifest.json" \
    "./usr/share/bastion/extension/firefox/manifest.json"
do
    assert_file_contains "$DEB_CONTENTS" "$expected_path"
done

DEB_CTRL_DIR="$WORK_DIR/deb-ctrl"
mkdir -p "$DEB_CTRL_DIR"
dpkg-deb --control "$DEB_FILE" "$DEB_CTRL_DIR"
[ -f "$DEB_CTRL_DIR/control" ] || fail "extracted .deb missing control file"
for ctrl_script in prerm postinst postrm; do
    [ -f "$DEB_CTRL_DIR/$ctrl_script" ] || fail "extracted .deb missing control script: $ctrl_script"
    [ -x "$DEB_CTRL_DIR/$ctrl_script" ] || fail "extracted .deb control script is not executable: $ctrl_script"
done
pass ".deb build, contents, metadata, and maintainer scripts verified"

echo "=== 7. Build and inspect .tar.gz release archive ==="
TAR_OUT_DIR="$WORK_DIR/tar-out"
"$REPO_ROOT/packaging/scripts/build-tarball.sh" \
    --version "$CARGO_VER" \
    --arch x86_64 \
    --bin-dir "$DUMMY_BIN_DIR" \
    --extension-dir "$REPO_ROOT/extension/dist" \
    --out-dir "$TAR_OUT_DIR"

TAR_PREFIX="bastion-v${CARGO_VER}-linux-x86_64"
TAR_FILE="$TAR_OUT_DIR/${TAR_PREFIX}.tar.gz"
[ -f "$TAR_FILE" ] || fail "expected tarball not created: $TAR_FILE"

TAR_CONTENTS="$WORK_DIR/tar-contents.txt"
tar -tzf "$TAR_FILE" > "$TAR_CONTENTS"
for expected_rel in \
    "${TAR_PREFIX}/bin/bastiond" \
    "${TAR_PREFIX}/bin/bastionctl" \
    "${TAR_PREFIX}/bin/bastion-nmh" \
    "${TAR_PREFIX}/bin/bastion-gui" \
    "${TAR_PREFIX}/lib/security/pam_bastion.so" \
    "${TAR_PREFIX}/systemd/bastiond.service" \
    "${TAR_PREFIX}/pam/bastion.conf" \
    "${TAR_PREFIX}/desktop/bastion.desktop" \
    "${TAR_PREFIX}/desktop/bastion.svg" \
    "${TAR_PREFIX}/nmh/com.bastion.nmh.chromium.json" \
    "${TAR_PREFIX}/nmh/com.bastion.nmh.firefox.json" \
    "${TAR_PREFIX}/extension/chrome/manifest.json" \
    "${TAR_PREFIX}/extension/firefox/manifest.json" \
    "${TAR_PREFIX}/scripts/prerm" \
    "${TAR_PREFIX}/scripts/postinst" \
    "${TAR_PREFIX}/scripts/postrm"
do
    assert_file_contains "$TAR_CONTENTS" "$expected_rel"
done
pass ".tar.gz build and archive layout verified"

echo "=== 8. RPM spec sanity checks (and rpmbuild if available) ==="
SPEC_FILE="$REPO_ROOT/packaging/rpm/bastion.spec"
if grep -Eq '@[A-Za-z0-9_]+@' "$SPEC_FILE"; then
    fail "unexpanded @...@ placeholder found in $SPEC_FILE"
fi

PREUN_SECTION="$WORK_DIR/rpm-preun.txt"
awk '/^%preun/{flag=1} /^%post($|[[:space:]])/{flag=0} flag{print}' "$SPEC_FILE" > "$PREUN_SECTION"
assert_file_contains "$PREUN_SECTION" "--check-locks"

FILES_SECTION="$WORK_DIR/rpm-files.txt"
awk '/^%files/{flag=1} flag{print}' "$SPEC_FILE" > "$FILES_SECTION"
for expected_rpm_entry in \
    "%{_bindir}/bastiond" \
    "%{_bindir}/bastionctl" \
    "%{_bindir}/bastion-nmh" \
    "%{_bindir}/bastion-gui" \
    "%{_libdir}/security/pam_bastion.so" \
    "%{_unitdir}/bastiond.service" \
    "%{_datadir}/applications/bastion.desktop" \
    "%{_datadir}/icons/hicolor/scalable/apps/bastion.svg" \
    "%{_docdir}/bastion/pam/bastion.conf" \
    "%{_datadir}/bastion/nmh/com.bastion.nmh.chromium.json" \
    "%{_datadir}/bastion/nmh/com.bastion.nmh.firefox.json" \
    "%{_datadir}/bastion/extension"
do
    assert_file_contains "$FILES_SECTION" "$expected_rpm_entry"
done

if command -v rpmbuild >/dev/null 2>&1; then
    RPM_OUT_DIR="$WORK_DIR/rpm-out"
    "$REPO_ROOT/packaging/rpm/build-rpm.sh" \
        --version "$CARGO_VER" \
        --arch x86_64 \
        --bin-dir "$DUMMY_BIN_DIR" \
        --extension-dir "$REPO_ROOT/extension/dist" \
        --out-dir "$RPM_OUT_DIR"
    find "$RPM_OUT_DIR" -maxdepth 1 -type f -name "bastion-${CARGO_VER}-1.*.rpm" | grep -q . \
        || fail "build-rpm.sh did not produce expected .rpm file"
    pass "RPM spec checks and rpmbuild package build passed"
else
    pass "RPM spec sanity checks passed (rpmbuild not installed; skipped binary RPM build)"
fi

echo "All packaging checks passed."
