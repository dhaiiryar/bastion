#!/usr/bin/env bash
set -euo pipefail

# Bastion macOS LaunchDaemon installer and uninstaller.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BIN_DIR="${BASTION_BIN_DIR:-${REPO_ROOT}/target/release}"
EXTENSION_DIR="${BASTION_EXTENSION_DIR:-${REPO_ROOT}/extension/dist}"
PLIST_SRC="${SCRIPT_DIR}/com.bastion.daemon.plist"
PREFIX_BIN="/usr/local/bin"
LAUNCHD_DIR="/Library/LaunchDaemons"
LAUNCHD_LABEL="com.bastion.daemon"
LAUNCHD_PLIST="${LAUNCHD_DIR}/${LAUNCHD_LABEL}.plist"
RUNTIME_DIR="/var/run/bastiond"
SUPPORT_DIR="/Library/Application Support/Bastion"
LOG_DIR="/var/log/bastiond"

DRY_RUN=0
UNINSTALL=0

usage() {
    cat <<'EOF'
Usage: install-macos.sh [OPTIONS]

Install or uninstall Bastion and its LaunchDaemon on macOS.

Options:
  --bin-dir <dir>       Directory containing compiled binaries (default: target/release)
  --extension-dir <dir> Directory containing built extension chrome/firefox dirs (default: extension/dist)
  --plist <path>        Path to com.bastion.daemon.plist (default: packaging/macos/com.bastion.daemon.plist)
  --dry-run         Print planned commands without modifying the system
  --uninstall       Verify no locks are active and remove Bastion
  -h, --help        Show this help message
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
    if [[ "$#" -lt 2 || -z "$2" ]]; then
        die "option '$1' requires a non-empty argument"
    fi
}

run_priv() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "+ $*"
        return 0
    fi
    if [[ "$(id -u)" -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        die "root privileges or 'sudo' are required to run: $*"
    fi
}

parse_args() {
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --bin-dir)
                need_arg "$@"
                BIN_DIR="$2"
                shift 2
                ;;
            --bin-dir=*)
                BIN_DIR="${1#*=}"
                [[ -n "$BIN_DIR" ]] || die "option '--bin-dir' requires a non-empty argument"
                shift
                ;;
            --extension-dir)
                need_arg "$@"
                EXTENSION_DIR="$2"
                shift 2
                ;;
            --extension-dir=*)
                EXTENSION_DIR="${1#*=}"
                [[ -n "$EXTENSION_DIR" ]] || die "option '--extension-dir' requires a non-empty argument"
                shift
                ;;
            --plist)
                need_arg "$@"
                PLIST_SRC="$2"
                shift 2
                ;;
            --plist=*)
                PLIST_SRC="${1#*=}"
                [[ -n "$PLIST_SRC" ]] || die "option '--plist' requires a non-empty argument"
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
}

resolve_bastiond_bin() {
    if [[ -n "${BASTIOND_BIN:-}" ]]; then
        [[ -x "$BASTIOND_BIN" ]] || die "BASTIOND_BIN='${BASTIOND_BIN}' is not executable"
        printf '%s' "$BASTIOND_BIN"
        return 0
    fi
    if [[ -x "${PREFIX_BIN}/bastiond" ]]; then
        printf '%s' "${PREFIX_BIN}/bastiond"
        return 0
    fi
    local found=""
    found="$(command -v bastiond 2>/dev/null || true)"
    if [[ -n "$found" && -x "$found" ]]; then
        printf '%s' "$found"
        return 0
    fi
    return 1
}

check_locks_before_uninstall() {
    local bin=""
    if bin="$(resolve_bastiond_bin)"; then
        if [[ "$(id -u)" -eq 0 || "$DRY_RUN" -eq 1 ]]; then
            if ! "$bin" --check-locks; then
                die "active Bastion locks prevent uninstallation; unlock or wait for expiry before removing"
            fi
        else
            if ! sudo "$bin" --check-locks; then
                die "active Bastion locks prevent uninstallation; unlock or wait for expiry before removing"
            fi
        fi
    else
        warn "bastiond binary not found; skipping lock check"
    fi
}

do_install() {
    [[ -f "$PLIST_SRC" ]] || die "LaunchDaemon plist not found: ${PLIST_SRC}"

    local required_bins=(bastiond bastionctl bastion-nmh)
    for bin in "${required_bins[@]}"; do
        [[ -x "${BIN_DIR}/${bin}" ]] || die "missing executable binary: ${BIN_DIR}/${bin}"
    done

    local browser
    for browser in chrome firefox; do
        [[ -f "${EXTENSION_DIR}/${browser}/manifest.json" ]] \
            || die "missing built ${browser} extension manifest: ${EXTENSION_DIR}/${browser}/manifest.json"
    done

    run_priv install -d -m 0755 -o root -g wheel "$PREFIX_BIN"
    for bin in "${required_bins[@]}"; do
        run_priv install -m 0755 -o root -g wheel "${BIN_DIR}/${bin}" "${PREFIX_BIN}/${bin}"
    done

    if [[ -x "${BIN_DIR}/bastion-gui" ]]; then
        run_priv install -m 0755 -o root -g wheel "${BIN_DIR}/bastion-gui" "${PREFIX_BIN}/bastion-gui"
    else
        info "Optional binary bastion-gui not found in ${BIN_DIR}; skipping."
    fi

    run_priv install -d -m 0755 -o root -g wheel "$RUNTIME_DIR"
    run_priv install -d -m 0700 -o root -g wheel "$SUPPORT_DIR"
    run_priv install -d -m 0755 -o root -g wheel "$SUPPORT_DIR/extension"
    for browser in chrome firefox; do
        run_priv rm -rf "$SUPPORT_DIR/extension/${browser}"
        run_priv cp -a "$EXTENSION_DIR/${browser}" "$SUPPORT_DIR/extension/${browser}"
    done
    run_priv chown -R root:wheel "$SUPPORT_DIR/extension"
    run_priv chmod -R u=rwX,go=rX "$SUPPORT_DIR/extension"
    run_priv install -d -m 0755 -o root -g wheel "$LOG_DIR"
    run_priv install -d -m 0755 -o root -g wheel "$LAUNCHD_DIR"

    run_priv install -m 0644 -o root -g wheel "$PLIST_SRC" "$LAUNCHD_PLIST"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        run_priv launchctl bootout "system/${LAUNCHD_LABEL}"
        run_priv launchctl bootstrap system "$LAUNCHD_PLIST"
    else
        run_priv launchctl bootout "system/${LAUNCHD_LABEL}" >/dev/null 2>&1 || true
        run_priv launchctl bootstrap system "$LAUNCHD_PLIST"
    fi

    info "Bastion installed and LaunchDaemon (${LAUNCHD_LABEL}) loaded."
}

do_uninstall() {
    # Always refuse uninstallation while any Bastion lock is active.
    check_locks_before_uninstall

    if [[ "$DRY_RUN" -eq 1 ]]; then
        run_priv launchctl bootout "system/${LAUNCHD_LABEL}"
    else
        run_priv launchctl bootout "system/${LAUNCHD_LABEL}" >/dev/null 2>&1 || true
    fi

    run_priv rm -f \
        "$LAUNCHD_PLIST" \
        "${PREFIX_BIN}/bastiond" \
        "${PREFIX_BIN}/bastionctl" \
        "${PREFIX_BIN}/bastion-nmh" \
        "${PREFIX_BIN}/bastion-gui"

    run_priv rm -rf "$RUNTIME_DIR" "$SUPPORT_DIR/extension"

    info "Bastion uninstalled successfully."
}

main() {
    parse_args "$@"
    if [[ "$UNINSTALL" -eq 1 ]]; then
        do_uninstall
    else
        do_install
    fi
}

main "$@"
