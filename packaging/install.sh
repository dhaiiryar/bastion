#!/bin/sh
set -eu

# Bastion Linux installer and uninstaller.

DEFAULT_REPO="${BASTION_REPO:-dhaiiryar/bastion}"
VERSION="latest"
METHOD="auto"
REPO="$DEFAULT_REPO"
OS_RELEASE="/etc/os-release"
OS_RELEASE_EXPLICIT=0
ARCH=""
VERIFY_SIGNATURE=0
SKIP_SIG_VERIFY=0
DRY_RUN=0
UNINSTALL=0
TMPDIR_WORK=""

cleanup() {
    if [ -n "$TMPDIR_WORK" ] && [ -d "$TMPDIR_WORK" ]; then
        rm -rf "$TMPDIR_WORK"
    fi
}
trap cleanup EXIT INT TERM

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Install or uninstall Bastion on Linux.

Options:
  --version <vX.Y.Z|latest>   Release version to install (default: latest)
  --method <auto|deb|rpm|tarball>
                              Installation method (default: auto)
  --repo <owner/repo>         GitHub repository (default: $BASTION_REPO or dhaiiryar/bastion)
  --os-release <path>         Path to os-release file (default: /etc/os-release)
  --arch <x86_64|aarch64>     Target architecture (default: uname -m; accepts amd64/arm64)
  --verify-signature          Require cosign or trusted GPG signature verification
  --skip-sig-verify           Skip cosign/GPG check (SHA-256 is always verified)
  --dry-run                   Print detected config, URLs, and commands without changing the host
  --uninstall                 Verify no locks are active and remove Bastion
  -h, --help                  Show this help message
EOF
}

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

warn() {
    printf 'Warning: %s\n' "$*" >&2
}

info() {
    printf '%s\n' "$*"
}

need_arg() {
    if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        die "option '$1' requires a non-empty argument"
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                need_arg "$@"
                VERSION="$2"
                shift 2
                ;;
            --version=*)
                VERSION="${1#*=}"
                [ -n "$VERSION" ] || die "option '--version' requires a non-empty argument"
                shift
                ;;
            --method)
                need_arg "$@"
                METHOD="$2"
                shift 2
                ;;
            --method=*)
                METHOD="${1#*=}"
                [ -n "$METHOD" ] || die "option '--method' requires a non-empty argument"
                shift
                ;;
            --repo)
                need_arg "$@"
                REPO="$2"
                shift 2
                ;;
            --repo=*)
                REPO="${1#*=}"
                [ -n "$REPO" ] || die "option '--repo' requires a non-empty argument"
                shift
                ;;
            --os-release)
                need_arg "$@"
                OS_RELEASE="$2"
                OS_RELEASE_EXPLICIT=1
                shift 2
                ;;
            --os-release=*)
                OS_RELEASE="${1#*=}"
                OS_RELEASE_EXPLICIT=1
                [ -n "$OS_RELEASE" ] || die "option '--os-release' requires a non-empty argument"
                shift
                ;;
            --arch)
                need_arg "$@"
                ARCH="$2"
                shift 2
                ;;
            --arch=*)
                ARCH="${1#*=}"
                [ -n "$ARCH" ] || die "option '--arch' requires a non-empty argument"
                shift
                ;;
            --verify-signature)
                VERIFY_SIGNATURE=1
                shift
                ;;
            --skip-sig-verify)
                SKIP_SIG_VERIFY=1
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            --uninstall)
                UNINSTALL=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown option: $1 (see --help)"
                ;;
        esac
    done

    if [ "$VERIFY_SIGNATURE" -eq 1 ] && [ "$SKIP_SIG_VERIFY" -eq 1 ]; then
        die "--verify-signature and --skip-sig-verify cannot be used together"
    fi

    case "$METHOD" in
        auto|deb|rpm|tarball)
            ;;
        *)
            die "invalid --method '$METHOD' (expected auto, deb, rpm, or tarball)"
            ;;
    esac

    case "$REPO" in
        */*)
            ;;
        *)
            die "invalid --repo '$REPO' (expected owner/repo)"
            ;;
    esac
}

normalize_arch() {
    raw_arch="$1"
    if [ -z "$raw_arch" ]; then
        raw_arch="$(uname -m)"
    fi
    case "$raw_arch" in
        x86_64|amd64)
            ARCH="x86_64"
            DEB_ARCH="amd64"
            RPM_ARCH="x86_64"
            ;;
        aarch64|arm64)
            ARCH="aarch64"
            DEB_ARCH="arm64"
            RPM_ARCH="aarch64"
            ;;
        *)
            die "unsupported architecture: $raw_arch (expected x86_64, amd64, aarch64, or arm64)"
            ;;
    esac
}

run_priv() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        die "root privileges or 'sudo' are required to run: $*"
    fi
}

priv_prefix() {
    if [ "$(id -u)" -eq 0 ]; then
        printf ''
    else
        printf 'sudo '
    fi
}

detect_http_client() {
    if command -v curl >/dev/null 2>&1; then
        printf 'curl'
    elif command -v wget >/dev/null 2>&1; then
        printf 'wget'
    else
        die "either 'curl' or 'wget' is required"
    fi
}

download_file() {
    url="$1"
    dest="$2"
    client="$(detect_http_client)"
    if [ "$client" = "curl" ]; then
        curl -fsSL -o "$dest" "$url"
    else
        wget -q -O "$dest" "$url"
    fi
}

fetch_stdout() {
    url="$1"
    client="$(detect_http_client)"
    if [ "$client" = "curl" ]; then
        curl -fsSL "$url"
    else
        wget -q -O - "$url"
    fi
}

resolve_latest_tag() {
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    web_url="https://github.com/${REPO}/releases/latest"
    resolved=""

    if command -v curl >/dev/null 2>&1; then
        resolved="$(curl -fsSL -H 'Accept: application/vnd.github+json' "$api_url" 2>/dev/null \
            | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
        if [ -z "$resolved" ]; then
            effective="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$web_url" 2>/dev/null || true)"
            case "$effective" in
                */releases/tag/*)
                    resolved="${effective##*/}"
                    ;;
            esac
        fi
    elif command -v wget >/dev/null 2>&1; then
        resolved="$(wget -q -O - "$api_url" 2>/dev/null \
            | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
        if [ -z "$resolved" ]; then
            effective="$(wget --max-redirect=10 --spider -S "$web_url" 2>&1 \
                | sed -n 's/^[[:space:]]*Location:[[:space:]]*\([^[:space:]]*\).*/\1/p' | tail -n 1 || true)"
            case "$effective" in
                */releases/tag/*)
                    resolved="${effective##*/}"
                    ;;
            esac
        fi
    else
        die "either 'curl' or 'wget' is required to resolve latest release"
    fi

    if [ -z "$resolved" ]; then
        die "failed to resolve latest release tag for '${REPO}' (pass --version vX.Y.Z explicitly)"
    fi
    printf '%s' "$resolved"
}

normalize_version() {
    raw="$1"
    if [ "$raw" = "latest" ]; then
        raw="$(resolve_latest_tag)"
    fi
    VER="${raw#v}"
    case "$VER" in
        ""|*/*|*" "*)
            die "invalid version '$1'"
            ;;
    esac
    TAG="v${VER}"
}

parse_os_release_field() {
    field="$1"
    file="$2"
    awk -F= -v key="$field" '
        $1 == key {
            val = substr($0, index($0, "=") + 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
            gsub(/^["'\'']|["'\'']$/, "", val)
            print tolower(val)
            exit
        }
    ' "$file"
}

match_distro_token() {
    token="$1"
    case "$token" in
        ubuntu|debian|pop|linuxmint|elementary|zorin|kali|raspbian)
            printf 'deb'
            return 0
            ;;
        fedora|rhel|centos|rocky|almalinux|ol|opensuse*|suse|sles)
            printf 'rpm'
            return 0
            ;;
        arch|manjaro|endeavouros|cachyos|garuda)
            printf 'tarball'
            return 0
            ;;
    esac
    return 1
}

detect_distro() {
    DISTRO_ID="unknown"
    DISTRO_ID_LIKE=""
    IS_ARCH_FAMILY=0
    DETECTED_METHOD="tarball"

    if [ ! -r "$OS_RELEASE" ]; then
        if [ "$OS_RELEASE_EXPLICIT" -eq 1 ]; then
            die "os-release file not readable: $OS_RELEASE"
        fi
        return 0
    fi

    DISTRO_ID="$(parse_os_release_field "ID" "$OS_RELEASE")"
    DISTRO_ID_LIKE="$(parse_os_release_field "ID_LIKE" "$OS_RELEASE")"
    [ -n "$DISTRO_ID" ] || DISTRO_ID="unknown"

    case "$DISTRO_ID" in
        arch|manjaro|endeavouros|cachyos|garuda)
            IS_ARCH_FAMILY=1
            ;;
    esac
    for like_tok in $DISTRO_ID_LIKE; do
        case "$like_tok" in
            arch)
                IS_ARCH_FAMILY=1
                ;;
        esac
    done

    if matched="$(match_distro_token "$DISTRO_ID" 2>/dev/null)"; then
        DETECTED_METHOD="$matched"
        return 0
    fi

    for like_tok in $DISTRO_ID_LIKE; do
        if matched="$(match_distro_token "$like_tok" 2>/dev/null)"; then
            DETECTED_METHOD="$matched"
            return 0
        fi
    done

    DETECTED_METHOD="tarball"
}

detect_pam_dir() {
    for candidate in \
        /usr/lib64/security \
        /usr/lib/x86_64-linux-gnu/security \
        /usr/lib/aarch64-linux-gnu/security \
        /usr/lib/security
    do
        if [ -d "$candidate" ]; then
            printf '%s' "$candidate"
            return 0
        fi
    done

    if [ "$ARCH" = "x86_64" ] && [ -d /usr/lib64 ]; then
        printf '/usr/lib64/security'
    else
        printf '/usr/lib/security'
    fi
}

select_rpm_installer() {
    if command -v dnf >/dev/null 2>&1; then
        printf 'dnf'
    elif command -v zypper >/dev/null 2>&1; then
        printf 'zypper'
    elif command -v rpm >/dev/null 2>&1; then
        printf 'rpm'
    else
        printf 'rpm'
    fi
}

select_deb_installer() {
    if command -v apt-get >/dev/null 2>&1; then
        printf 'apt-get'
    else
        printf 'dpkg'
    fi
}

check_locks_before_uninstall() {
    bin=""
    if [ -n "${BASTIOND_BIN:-}" ]; then
        if [ ! -x "$BASTIOND_BIN" ]; then
            die "BASTIOND_BIN='$BASTIOND_BIN' is not executable"
        fi
        bin="$BASTIOND_BIN"
    elif [ -x /usr/bin/bastiond ]; then
        bin="/usr/bin/bastiond"
    else
        found="$(command -v bastiond 2>/dev/null || true)"
        if [ -n "$found" ] && [ -x "$found" ]; then
            bin="$found"
        fi
    fi

    if [ -n "$bin" ]; then
        if [ "$(id -u)" -eq 0 ] || [ "$DRY_RUN" -eq 1 ]; then
            if ! "$bin" --check-locks; then
                die "active Bastion locks prevent uninstallation; unlock or wait for expiry before removing"
            fi
        else
            if ! run_priv "$bin" --check-locks; then
                die "active Bastion locks prevent uninstallation; unlock or wait for expiry before removing"
            fi
        fi
    else
        warn "bastiond binary not found; skipping lock check"
    fi
}

is_deb_installed() {
    command -v dpkg-query >/dev/null 2>&1 \
        && dpkg-query -W -f='${Status}\n' bastion 2>/dev/null | grep -q 'install ok installed'
}

is_rpm_installed() {
    command -v rpm >/dev/null 2>&1 && rpm -q bastion >/dev/null 2>&1
}

do_uninstall() {
    # Always verify no Bastion locks are active before taking any removal action.
    check_locks_before_uninstall

    pp="$(priv_prefix)"
    deb_installed=0
    rpm_installed=0
    if is_deb_installed; then
        deb_installed=1
    elif is_rpm_installed; then
        rpm_installed=1
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        info "Mode: uninstall (dry-run)"
        info "Lock check: passed"
        if [ "$deb_installed" -eq 1 ]; then
            deb_mgr="$(select_deb_installer)"
            if [ "$deb_mgr" = "apt-get" ]; then
                info "Would run: ${pp}apt-get remove -y bastion"
            else
                info "Would run: ${pp}dpkg -r bastion"
            fi
        elif [ "$rpm_installed" -eq 1 ]; then
            rpm_mgr="$(select_rpm_installer)"
            case "$rpm_mgr" in
                dnf) info "Would run: ${pp}dnf remove -y bastion" ;;
                zypper) info "Would run: ${pp}zypper --non-interactive remove bastion" ;;
                *) info "Would run: ${pp}rpm -e bastion" ;;
            esac
        else
            info "Would run (if systemd active): ${pp}systemctl stop bastiond.service"
            info "Would run (if systemd active): ${pp}systemctl disable bastiond.service"
            info "Would remove Bastion binaries, PAM module, systemd unit, NMH manifests, desktop/icon, extension, and docs"
        fi
        info "Would run (if systemd active): ${pp}systemctl daemon-reload"
        return 0
    fi

    if [ "$deb_installed" -eq 1 ]; then
        deb_mgr="$(select_deb_installer)"
        if [ "$deb_mgr" = "apt-get" ]; then
            run_priv apt-get remove -y bastion
        else
            run_priv dpkg -r bastion
        fi
    elif [ "$rpm_installed" -eq 1 ]; then
        rpm_mgr="$(select_rpm_installer)"
        case "$rpm_mgr" in
            dnf) run_priv dnf remove -y bastion ;;
            zypper) run_priv zypper --non-interactive remove bastion ;;
            *) run_priv rpm -e bastion ;;
        esac
    else
        if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
            run_priv systemctl stop bastiond.service || true
            run_priv systemctl disable bastiond.service || true
        fi

        run_priv rm -f \
            /usr/bin/bastiond \
            /usr/bin/bastionctl \
            /usr/bin/bastion-nmh \
            /usr/bin/bastion-gui \
            /usr/lib64/security/pam_bastion.so \
            /usr/lib/x86_64-linux-gnu/security/pam_bastion.so \
            /usr/lib/aarch64-linux-gnu/security/pam_bastion.so \
            /usr/lib/security/pam_bastion.so \
            /usr/lib/systemd/system/bastiond.service \
            /usr/share/applications/bastion.desktop \
            /usr/share/icons/hicolor/scalable/apps/bastion.svg \
            /etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json \
            /etc/chromium/native-messaging-hosts/com.bastion.nmh.json \
            /usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json \
            /usr/lib64/mozilla/native-messaging-hosts/com.bastion.nmh.json
        run_priv rm -rf /usr/share/bastion /usr/share/doc/bastion

        if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
            run_priv gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
        fi
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        run_priv systemctl daemon-reload || true
    fi

    info "Bastion uninstalled successfully."
}

verify_signatures() {
    sums_file="$1"
    base_url="$2"

    if [ "$SKIP_SIG_VERIFY" -eq 1 ]; then
        info "Skipping cryptographic signature verification (--skip-sig-verify); SHA-256 will still be verified."
        return 0
    fi

    sig_verified=0

    if command -v cosign >/dev/null 2>&1; then
        bundle_file="${TMPDIR_WORK}/SHA256SUMS.bundle"
        if download_file "${base_url}/SHA256SUMS.bundle" "$bundle_file" 2>/dev/null; then
            if cosign verify-blob \
                --bundle "$bundle_file" \
                --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${TAG}" \
                --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
                "$sums_file"
            then
                sig_verified=1
                info "Verified SHA256SUMS signature with cosign."
            else
                die "cosign signature verification failed for SHA256SUMS"
            fi
        else
            warn "failed to download SHA256SUMS.bundle for cosign verification"
        fi
    fi

    if [ "$sig_verified" -ne 1 ] && command -v gpg >/dev/null 2>&1; then
        asc_file="${TMPDIR_WORK}/SHA256SUMS.asc"
        if download_file "${base_url}/SHA256SUMS.asc" "$asc_file" 2>/dev/null; then
            gpg_out="${TMPDIR_WORK}/gpg-status.txt"
            if gpg --status-fd 1 --verify "$asc_file" "$sums_file" >"$gpg_out" 2>&1; then
                sig_verified=1
                info "Verified SHA256SUMS signature with gpg."
            else
                if grep -qE '\[GNUPG:\] (BADSIG|ERRSIG|REVKEYSIG|EXPKEYSIG)' "$gpg_out" 2>/dev/null \
                    && ! grep -q '\[GNUPG:\] NO_PUBKEY' "$gpg_out" 2>/dev/null
                then
                    cat "$gpg_out" >&2
                    die "GPG signature verification failed for SHA256SUMS"
                fi
                if [ "$VERIFY_SIGNATURE" -eq 1 ]; then
                    cat "$gpg_out" >&2
                    die "GPG signature verification did not succeed against a trusted key (--verify-signature)"
                fi
                warn "GPG public key for SHA256SUMS.asc is not trusted in local keyring"
            fi
        else
            warn "SHA256SUMS.asc not available for GPG verification"
        fi
    fi

    if [ "$sig_verified" -ne 1 ]; then
        if [ "$VERIFY_SIGNATURE" -eq 1 ]; then
            die "cryptographic signature verification required (--verify-signature) but neither cosign nor trusted GPG verification succeeded"
        fi
        info "Notice: cryptographic signature not verified (cosign or trusted GPG key unavailable); continuing with SHA-256 verification."
    fi
}

resolve_rpm_artifact_from_sums() {
    sums_file="$1"
    default_name="bastion-${VER}-1.${RPM_ARCH}.rpm"

    exact_match="$(awk -v name="$default_name" '
        {
            f = $2
            sub(/^\.\//, "", f)
            sub(/^\*/, "", f)
            if (f == name) { print f; exit }
        }
    ' "$sums_file")"
    if [ -n "$exact_match" ]; then
        printf '%s' "$exact_match"
        return 0
    fi

    # Support RPM dist-tag variants such as bastion-0.1.0-1.fc41.x86_64.rpm.
    dist_match="$(awk -v ver="$VER" -v arch="$RPM_ARCH" '
        {
            f = $2
            sub(/^\.\//, "", f)
            sub(/^\*/, "", f)
            prefix = "bastion-" ver "-1."
            suffix = "." arch ".rpm"
            if (index(f, prefix) == 1 && length(f) > length(prefix) + length(suffix) \
                && substr(f, length(f) - length(suffix) + 1) == suffix) {
                print f
                exit
            }
        }
    ' "$sums_file")"
    if [ -n "$dist_match" ]; then
        printf '%s' "$dist_match"
        return 0
    fi

    printf '%s' "$default_name"
}

verify_sha256() {
    sums_file="$1"
    artifact_path="$2"
    artifact_name="$3"

    command -v sha256sum >/dev/null 2>&1 || die "'sha256sum' is required for integrity verification"

    expected="$(awk -v name="$artifact_name" '
        {
            f = $2
            sub(/^\.\//, "", f)
            sub(/^\*/, "", f)
            if (f == name) { print $1; exit }
        }
    ' "$sums_file")"

    if [ -z "$expected" ]; then
        die "artifact '$artifact_name' not found in SHA256SUMS"
    fi

    actual="$(sha256sum "$artifact_path" | awk '{print $1}')"
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 mismatch for '$artifact_name' (expected $expected, got $actual)"
    fi
    info "Verified SHA-256 checksum for $artifact_name."
}

find_in_extracted() {
    root="$1"
    shift
    for rel in "$@"; do
        if [ -f "${root}/${rel}" ]; then
            printf '%s' "${root}/${rel}"
            return 0
        fi
    done
    return 1
}

find_by_name() {
    root="$1"
    name="$2"
    find "$root" -type f -name "$name" | head -n 1
}

install_tarball() {
    tarball_path="$1"
    extract_dir="${TMPDIR_WORK}/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$tarball_path" -C "$extract_dir"

    root_dir="$extract_dir"
    top_count="$(find "$extract_dir" -mindepth 1 -maxdepth 1 | wc -l | awk '{print $1}')"
    if [ "$top_count" -eq 1 ]; then
        only_entry="$(find "$extract_dir" -mindepth 1 -maxdepth 1)"
        if [ -d "$only_entry" ]; then
            root_dir="$only_entry"
        fi
    fi

    pam_dir="$(detect_pam_dir)"

    for bin in bastiond bastionctl bastion-nmh bastion-gui; do
        src="$(find_in_extracted "$root_dir" "usr/bin/${bin}" "bin/${bin}" "${bin}" || true)"
        if [ -z "$src" ]; then
            src="$(find_by_name "$root_dir" "$bin")"
        fi
        [ -n "$src" ] || die "tarball missing required binary: $bin"
        run_priv install -Dm0755 "$src" "/usr/bin/${bin}"
    done

    pam_src="$(find_in_extracted "$root_dir" \
        "usr/lib64/security/pam_bastion.so" \
        "usr/lib/security/pam_bastion.so" \
        "lib/security/pam_bastion.so" \
        "usr/lib/pam_bastion.so" \
        "usr/lib/libpam_bastion.so" \
        "lib/pam_bastion.so" \
        "lib/libpam_bastion.so" \
        "pam_bastion.so" \
        "libpam_bastion.so" || true)"
    if [ -z "$pam_src" ]; then
        pam_src="$(find "$root_dir" -type f \( -name "pam_bastion.so" -o -name "libpam_bastion.so" \) | head -n 1)"
    fi
    [ -n "$pam_src" ] || die "tarball missing PAM module (pam_bastion.so)"
    run_priv install -Dm0755 "$pam_src" "${pam_dir}/pam_bastion.so"

    unit_src="$(find_in_extracted "$root_dir" \
        "usr/lib/systemd/system/bastiond.service" \
        "lib/systemd/system/bastiond.service" \
        "systemd/bastiond.service" \
        "bastiond.service" || true)"
    if [ -z "$unit_src" ]; then
        unit_src="$(find_by_name "$root_dir" "bastiond.service")"
    fi
    [ -n "$unit_src" ] || die "tarball missing systemd unit bastiond.service"
    run_priv install -Dm0644 "$unit_src" /usr/lib/systemd/system/bastiond.service

    desktop_src="$(find_in_extracted "$root_dir" \
        "usr/share/applications/bastion.desktop" \
        "share/applications/bastion.desktop" \
        "desktop/bastion.desktop" \
        "bastion.desktop" || true)"
    [ -n "$desktop_src" ] || desktop_src="$(find_by_name "$root_dir" "bastion.desktop")"
    if [ -n "$desktop_src" ]; then
        run_priv install -Dm0644 "$desktop_src" /usr/share/applications/bastion.desktop
    fi

    icon_src="$(find_in_extracted "$root_dir" \
        "usr/share/icons/hicolor/scalable/apps/bastion.svg" \
        "share/icons/hicolor/scalable/apps/bastion.svg" \
        "desktop/bastion.svg" \
        "bastion.svg" || true)"
    [ -n "$icon_src" ] || icon_src="$(find_by_name "$root_dir" "bastion.svg")"
    if [ -n "$icon_src" ]; then
        run_priv install -Dm0644 "$icon_src" /usr/share/icons/hicolor/scalable/apps/bastion.svg
    fi

    chrome_nmh="$(find_in_extracted "$root_dir" \
        "etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json" \
        "etc/chromium/native-messaging-hosts/com.bastion.nmh.json" \
        "nmh/com.bastion.nmh.chromium.json" \
        "usr/share/bastion/nmh/com.bastion.nmh.chromium.json" \
        "share/bastion/nmh/com.bastion.nmh.chromium.json" || true)"
    [ -n "$chrome_nmh" ] || chrome_nmh="$(find_by_name "$root_dir" "com.bastion.nmh.chromium.json")"
    if [ -n "$chrome_nmh" ]; then
        run_priv install -Dm0644 "$chrome_nmh" /etc/opt/chrome/native-messaging-hosts/com.bastion.nmh.json
        run_priv install -Dm0644 "$chrome_nmh" /etc/chromium/native-messaging-hosts/com.bastion.nmh.json
    fi

    firefox_nmh="$(find_in_extracted "$root_dir" \
        "usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json" \
        "usr/lib64/mozilla/native-messaging-hosts/com.bastion.nmh.json" \
        "nmh/com.bastion.nmh.firefox.json" \
        "usr/share/bastion/nmh/com.bastion.nmh.firefox.json" \
        "share/bastion/nmh/com.bastion.nmh.firefox.json" || true)"
    [ -n "$firefox_nmh" ] || firefox_nmh="$(find_by_name "$root_dir" "com.bastion.nmh.firefox.json")"
    if [ -n "$firefox_nmh" ]; then
        run_priv install -Dm0644 "$firefox_nmh" /usr/lib/mozilla/native-messaging-hosts/com.bastion.nmh.json
        if [ -d /usr/lib64/mozilla ]; then
            run_priv install -Dm0644 "$firefox_nmh" /usr/lib64/mozilla/native-messaging-hosts/com.bastion.nmh.json
        fi
    fi

    pam_conf="$(find_in_extracted "$root_dir" \
        "usr/share/bastion/pam/bastion.conf" \
        "share/bastion/pam/bastion.conf" \
        "usr/share/doc/bastion/bastion.conf" \
        "pam/bastion.conf" || true)"
    [ -n "$pam_conf" ] || pam_conf="$(find_by_name "$root_dir" "bastion.conf")"
    if [ -n "$pam_conf" ]; then
        run_priv install -Dm0644 "$pam_conf" /usr/share/bastion/pam/bastion.conf
    fi

    ext_src=""
    for ext_cand in "usr/share/bastion/extension" "share/bastion/extension" "extension"; do
        if [ -d "${root_dir}/${ext_cand}" ]; then
            ext_src="${root_dir}/${ext_cand}"
            break
        fi
    done
    if [ -n "$ext_src" ]; then
        run_priv mkdir -p /usr/share/bastion/extension
        run_priv cp -a "${ext_src}/." /usr/share/bastion/extension/
        run_priv chown -R 0:0 /usr/share/bastion/extension
    fi

    doc_src=""
    for doc_cand in "usr/share/doc/bastion" "share/doc/bastion" "doc" "docs"; do
        if [ -d "${root_dir}/${doc_cand}" ]; then
            doc_src="${root_dir}/${doc_cand}"
            break
        fi
    done
    if [ -n "$doc_src" ]; then
        run_priv mkdir -p /usr/share/doc/bastion
        run_priv cp -a "${doc_src}/." /usr/share/doc/bastion/
        run_priv chown -R 0:0 /usr/share/doc/bastion
    elif [ -f "${root_dir}/README.md" ]; then
        run_priv install -Dm0644 "${root_dir}/README.md" /usr/share/doc/bastion/README.md
    fi

    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
        run_priv gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        run_priv systemctl daemon-reload
        run_priv systemctl enable bastiond.service
        if systemctl is-active --quiet bastiond.service; then
            run_priv systemctl kill --kill-who=main -s SIGTERM bastiond.service
        else
            run_priv systemctl start bastiond.service
        fi
    else
        warn "systemd does not appear to be running; enable and start bastiond.service manually"
    fi
}

print_dry_run_install() {
    base_url="$1"
    artifact="$2"
    pp="$(priv_prefix)"

    info "Mode: install (dry-run)"
    info "Repository: ${REPO}"
    info "Version: ${VER} (tag: ${TAG})"
    info "OS release: ${OS_RELEASE} (ID=${DISTRO_ID}, ID_LIKE=${DISTRO_ID_LIKE:-none})"
    info "Architecture: ${ARCH} (deb=${DEB_ARCH}, rpm=${RPM_ARCH})"
    info "Resolved method: ${RESOLVED_METHOD}"
    if [ "$IS_ARCH_FAMILY" -eq 1 ]; then
        info "Note: Arch Linux AUR packages ('bastion' and 'bastion-bin') are also available."
    fi
    info "Download URLs:"
    info "  Artifact:  ${base_url}/${artifact}"
    info "  Checksums: ${base_url}/SHA256SUMS"
    if [ "$SKIP_SIG_VERIFY" -eq 0 ]; then
        info "  Cosign:    ${base_url}/SHA256SUMS.bundle"
        info "  GPG:       ${base_url}/SHA256SUMS.asc"
    fi
    info "Verification:"
    if [ "$SKIP_SIG_VERIFY" -eq 1 ]; then
        info "  Signature: skipped (--skip-sig-verify)"
    elif [ "$VERIFY_SIGNATURE" -eq 1 ]; then
        info "  Signature: required (cosign or trusted GPG)"
    else
        info "  Signature: verify with cosign or trusted GPG if available"
    fi
    info "  Checksum:  sha256sum against SHA256SUMS (always required)"

    info "Planned install commands:"
    case "$RESOLVED_METHOD" in
        deb)
            deb_mgr="$(select_deb_installer)"
            if [ "$deb_mgr" = "apt-get" ]; then
                info "  ${pp}apt-get install -y /tmp/<tmpdir>/${artifact}"
            else
                info "  ${pp}dpkg -i /tmp/<tmpdir>/${artifact}"
            fi
            ;;
        rpm)
            rpm_mgr="$(select_rpm_installer)"
            case "$rpm_mgr" in
                dnf) info "  ${pp}dnf install -y /tmp/<tmpdir>/${artifact}" ;;
                zypper) info "  ${pp}zypper --non-interactive install /tmp/<tmpdir>/${artifact}" ;;
                *) info "  ${pp}rpm -Uvh /tmp/<tmpdir>/${artifact}" ;;
            esac
            ;;
        tarball)
            pam_dir="$(detect_pam_dir)"
            info "  tar -xzf /tmp/<tmpdir>/${artifact} -C /tmp/<tmpdir>/extract"
            info "  ${pp}install -Dm0755 <bin> /usr/bin/{bastiond,bastionctl,bastion-nmh,bastion-gui}"
            info "  ${pp}install -Dm0755 <pam_bastion.so> ${pam_dir}/pam_bastion.so"
            info "  ${pp}install -Dm0644 <bastiond.service> /usr/lib/systemd/system/bastiond.service"
            info "  ${pp}install desktop, icon, NMH manifests, extension, and docs to /etc and /usr/share"
            info "  ${pp}systemctl daemon-reload && ${pp}systemctl enable bastiond.service && ${pp}systemctl start bastiond.service"
            ;;
    esac
}

do_install() {
    normalize_arch "$ARCH"
    detect_distro

    if [ "$METHOD" = "auto" ]; then
        RESOLVED_METHOD="$DETECTED_METHOD"
    else
        RESOLVED_METHOD="$METHOD"
    fi

    normalize_version "$VERSION"
    base_url="https://github.com/${REPO}/releases/download/${TAG}"

    case "$RESOLVED_METHOD" in
        deb)
            artifact="bastion_${VER}_${DEB_ARCH}.deb"
            ;;
        rpm)
            artifact="bastion-${VER}-1.${RPM_ARCH}.rpm"
            ;;
        tarball)
            artifact="bastion-${TAG}-linux-${ARCH}.tar.gz"
            ;;
    esac

    if [ "$DRY_RUN" -eq 1 ]; then
        print_dry_run_install "$base_url" "$artifact"
        return 0
    fi

    if [ "$IS_ARCH_FAMILY" -eq 1 ]; then
        info "Note: Arch Linux AUR packages ('bastion' and 'bastion-bin') are also available."
    fi

    TMPDIR_WORK="$(mktemp -d)"
    sums_file="${TMPDIR_WORK}/SHA256SUMS"

    info "Downloading SHA256SUMS from ${base_url}/SHA256SUMS..."
    download_file "${base_url}/SHA256SUMS" "$sums_file" || die "failed to download SHA256SUMS"

    verify_signatures "$sums_file" "$base_url"

    if [ "$RESOLVED_METHOD" = "rpm" ]; then
        artifact="$(resolve_rpm_artifact_from_sums "$sums_file")"
    fi

    pkg_path="${TMPDIR_WORK}/${artifact}"
    info "Downloading ${base_url}/${artifact}..."
    download_file "${base_url}/${artifact}" "$pkg_path" || die "failed to download ${artifact}"

    verify_sha256 "$sums_file" "$pkg_path" "$artifact"

    info "Installing Bastion ${TAG} via ${RESOLVED_METHOD}..."
    case "$RESOLVED_METHOD" in
        deb)
            deb_mgr="$(select_deb_installer)"
            if [ "$deb_mgr" = "apt-get" ]; then
                run_priv apt-get install -y "$pkg_path"
            else
                run_priv dpkg -i "$pkg_path"
            fi
            ;;
        rpm)
            rpm_mgr="$(select_rpm_installer)"
            case "$rpm_mgr" in
                dnf)
                    run_priv dnf install -y "$pkg_path"
                    ;;
                zypper)
                    run_priv zypper --non-interactive install "$pkg_path"
                    ;;
                *)
                    run_priv rpm -Uvh "$pkg_path"
                    ;;
            esac
            ;;
        tarball)
            install_tarball "$pkg_path"
            ;;
    esac

    info "Bastion ${TAG} installed successfully."
}

main() {
    parse_args "$@"
    if [ "$UNINSTALL" -eq 1 ]; then
        do_uninstall
    else
        do_install
    fi
}

main "$@"
