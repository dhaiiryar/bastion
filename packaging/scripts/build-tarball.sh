#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

usage() {
    cat <<'EOF'
Usage: build-tarball.sh [OPTIONS]

Options:
  --version <ver>            Package version (default: workspace version in Cargo.toml)
  --arch <x86_64|aarch64>    Target architecture (default: host uname -m)
  --bin-dir <dir>            Directory containing compiled binaries (default: target/release)
  --extension-dir <dir>      Directory containing built extension chrome/firefox dirs (default: extension/dist)
  --allow-missing-extension  Allow building tarball when extension dist is absent
  --out-dir <dir>            Output directory for .tar.gz file (default: dist)
  -h, --help                 Show this help message
EOF
}

parse_workspace_version() {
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

normalize_arch() {
    case "$1" in
        x86_64|amd64)
            printf '%s\n' "x86_64"
            ;;
        aarch64|arm64)
            printf '%s\n' "aarch64"
            ;;
        *)
            echo "build-tarball.sh: unsupported architecture '$1' (expected x86_64 or aarch64)" >&2
            exit 1
            ;;
    esac
}

version=""
arch=""
bin_dir="$REPO_ROOT/target/release"
extension_dir="$REPO_ROOT/extension/dist"
allow_missing_extension=0
out_dir="$REPO_ROOT/dist"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || { echo "build-tarball.sh: --version requires an argument" >&2; exit 1; }
            version="$2"
            shift 2
            ;;
        --arch)
            [ "$#" -ge 2 ] || { echo "build-tarball.sh: --arch requires an argument" >&2; exit 1; }
            arch="$2"
            shift 2
            ;;
        --bin-dir)
            [ "$#" -ge 2 ] || { echo "build-tarball.sh: --bin-dir requires an argument" >&2; exit 1; }
            bin_dir="$2"
            shift 2
            ;;
        --extension-dir)
            [ "$#" -ge 2 ] || { echo "build-tarball.sh: --extension-dir requires an argument" >&2; exit 1; }
            extension_dir="$2"
            shift 2
            ;;
        --allow-missing-extension)
            allow_missing_extension=1
            shift
            ;;
        --out-dir)
            [ "$#" -ge 2 ] || { echo "build-tarball.sh: --out-dir requires an argument" >&2; exit 1; }
            out_dir="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "build-tarball.sh: unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ -z "$version" ]; then
    version=$(parse_workspace_version)
    if [ -z "$version" ]; then
        echo "build-tarball.sh: failed to parse workspace version from Cargo.toml" >&2
        exit 1
    fi
fi

if [ -z "$arch" ]; then
    arch=$(uname -m)
fi
arch=$(normalize_arch "$arch")

for bin in bastiond bastionctl bastion-nmh bastion-gui libpam_bastion.so; do
    if [ ! -f "$bin_dir/$bin" ]; then
        echo "build-tarball.sh: missing required binary '$bin_dir/$bin'" >&2
        exit 1
    fi
done

has_extension=0
if [ -d "$extension_dir/chrome" ] && [ -d "$extension_dir/firefox" ]; then
    has_extension=1
elif [ "$allow_missing_extension" -eq 0 ]; then
    echo "build-tarball.sh: extension directory '$extension_dir' must contain chrome and firefox subdirectories (or pass --allow-missing-extension)" >&2
    exit 1
else
    echo "build-tarball.sh: warning: extension dist missing under '$extension_dir'; continuing without extension" >&2
fi

stage_dir=$(mktemp -d)
cleanup() {
    rm -rf "$stage_dir"
}
trap cleanup EXIT INT TERM

top_name="bastion-v${version}-linux-${arch}"
root_dir="$stage_dir/$top_name"

for bin in bastiond bastionctl bastion-nmh bastion-gui; do
    install -D -m 0755 "$bin_dir/$bin" "$root_dir/bin/$bin"
done

install -D -m 0644 "$bin_dir/libpam_bastion.so" "$root_dir/lib/security/pam_bastion.so"
install -D -m 0644 "$REPO_ROOT/packaging/systemd/bastiond.service" "$root_dir/systemd/bastiond.service"
install -D -m 0644 "$REPO_ROOT/packaging/pam/bastion.conf" "$root_dir/pam/bastion.conf"
install -D -m 0644 "$REPO_ROOT/packaging/desktop/bastion.desktop" "$root_dir/desktop/bastion.desktop"
install -D -m 0644 "$REPO_ROOT/packaging/desktop/bastion.svg" "$root_dir/desktop/bastion.svg"
install -D -m 0644 "$REPO_ROOT/packaging/nmh/com.bastion.nmh.chromium.json" "$root_dir/nmh/com.bastion.nmh.chromium.json"
install -D -m 0644 "$REPO_ROOT/packaging/nmh/com.bastion.nmh.firefox.json" "$root_dir/nmh/com.bastion.nmh.firefox.json"

for script in prerm postinst postrm; do
    install -D -m 0755 "$REPO_ROOT/packaging/scripts/$script" "$root_dir/scripts/$script"
done

if [ "$has_extension" -eq 1 ]; then
    mkdir -p "$root_dir/extension"
    cp -a "$extension_dir/chrome" "$root_dir/extension/chrome"
    cp -a "$extension_dir/firefox" "$root_dir/extension/firefox"
    find "$root_dir/extension" -type d -exec chmod 0755 {} +
    find "$root_dir/extension" -type f -exec chmod 0644 {} +
fi

mkdir -p "$out_dir"
out_dir_abs=$(CDPATH= cd -- "$out_dir" && pwd)
out_tar="$out_dir_abs/${top_name}.tar.gz"

if tar --help 2>/dev/null | grep -q -- '--sort='; then
    tar --sort=name --owner=0 --group=0 --numeric-owner -czf "$out_tar" -C "$stage_dir" "$top_name"
else
    tar -czf "$out_tar" -C "$stage_dir" "$top_name"
fi

echo "Built $out_tar"
