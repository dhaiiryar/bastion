#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

usage() {
    cat <<'EOF'
Usage: build-deb.sh [OPTIONS]

Options:
  --version <ver>            Package version (default: workspace version in Cargo.toml)
  --arch <amd64|arm64>       Debian architecture (default: dpkg/uname host arch)
  --bin-dir <dir>            Directory containing compiled binaries (default: target/release)
  --extension-dir <dir>      Directory containing built extension chrome/firefox dirs (default: extension/dist)
  --allow-missing-extension  Allow building package when extension dist is absent
  --out-dir <dir>            Output directory for .deb file (default: dist)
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
        amd64|x86_64)
            printf '%s\n' "amd64"
            ;;
        arm64|aarch64)
            printf '%s\n' "arm64"
            ;;
        *)
            echo "build-deb.sh: unsupported architecture '$1' (expected amd64 or arm64)" >&2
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
            [ "$#" -ge 2 ] || { echo "build-deb.sh: --version requires an argument" >&2; exit 1; }
            version="$2"
            shift 2
            ;;
        --arch)
            [ "$#" -ge 2 ] || { echo "build-deb.sh: --arch requires an argument" >&2; exit 1; }
            arch="$2"
            shift 2
            ;;
        --bin-dir)
            [ "$#" -ge 2 ] || { echo "build-deb.sh: --bin-dir requires an argument" >&2; exit 1; }
            bin_dir="$2"
            shift 2
            ;;
        --extension-dir)
            [ "$#" -ge 2 ] || { echo "build-deb.sh: --extension-dir requires an argument" >&2; exit 1; }
            extension_dir="$2"
            shift 2
            ;;
        --allow-missing-extension)
            allow_missing_extension=1
            shift
            ;;
        --out-dir)
            [ "$#" -ge 2 ] || { echo "build-deb.sh: --out-dir requires an argument" >&2; exit 1; }
            out_dir="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "build-deb.sh: unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "build-deb.sh: dpkg-deb not found in PATH" >&2
    exit 1
fi

if [ -z "$version" ]; then
    version=$(parse_workspace_version)
    if [ -z "$version" ]; then
        echo "build-deb.sh: failed to parse workspace version from Cargo.toml" >&2
        exit 1
    fi
fi

if [ -z "$arch" ]; then
    if command -v dpkg >/dev/null 2>&1; then
        arch=$(dpkg --print-architecture)
    else
        arch=$(uname -m)
    fi
fi
arch=$(normalize_arch "$arch")

case "$arch" in
    amd64)
        multiarch="x86_64-linux-gnu"
        ;;
    arm64)
        multiarch="aarch64-linux-gnu"
        ;;
esac

for bin in bastiond bastionctl bastion-nmh bastion-gui libpam_bastion.so; do
    if [ ! -f "$bin_dir/$bin" ]; then
        echo "build-deb.sh: missing required binary '$bin_dir/$bin'" >&2
        exit 1
    fi
done

has_extension=0
if [ -d "$extension_dir/chrome" ] && [ -d "$extension_dir/firefox" ]; then
    has_extension=1
elif [ "$allow_missing_extension" -eq 0 ]; then
    echo "build-deb.sh: extension directory '$extension_dir' must contain chrome and firefox subdirectories (or pass --allow-missing-extension)" >&2
    exit 1
else
    echo "build-deb.sh: warning: extension dist missing under '$extension_dir'; continuing without extension" >&2
fi

stage_dir=$(mktemp -d)
chmod 0755 "$stage_dir"
cleanup() {
    rm -rf "$stage_dir"
}
trap cleanup EXIT INT TERM

for bin in bastiond bastionctl bastion-nmh bastion-gui; do
    install -D -m 0755 "$bin_dir/$bin" "$stage_dir/usr/bin/$bin"
done

install -D -m 0644 "$bin_dir/libpam_bastion.so" "$stage_dir/usr/lib/$multiarch/security/pam_bastion.so"
install -D -m 0644 "$REPO_ROOT/packaging/systemd/bastiond.service" "$stage_dir/usr/lib/systemd/system/bastiond.service"
install -D -m 0644 "$REPO_ROOT/packaging/desktop/bastion.desktop" "$stage_dir/usr/share/applications/bastion.desktop"
install -D -m 0644 "$REPO_ROOT/packaging/desktop/bastion.svg" "$stage_dir/usr/share/icons/hicolor/scalable/apps/bastion.svg"
install -D -m 0644 "$REPO_ROOT/packaging/pam/bastion.conf" "$stage_dir/usr/share/doc/bastion/pam/bastion.conf"
install -D -m 0644 "$REPO_ROOT/packaging/nmh/com.bastion.nmh.chromium.json" "$stage_dir/usr/share/bastion/nmh/com.bastion.nmh.chromium.json"
install -D -m 0644 "$REPO_ROOT/packaging/nmh/com.bastion.nmh.firefox.json" "$stage_dir/usr/share/bastion/nmh/com.bastion.nmh.firefox.json"

if [ "$has_extension" -eq 1 ]; then
    mkdir -p "$stage_dir/usr/share/bastion/extension"
    cp -a "$extension_dir/chrome" "$stage_dir/usr/share/bastion/extension/chrome"
    cp -a "$extension_dir/firefox" "$stage_dir/usr/share/bastion/extension/firefox"
    find "$stage_dir/usr/share/bastion/extension" -type d -exec chmod 0755 {} +
    find "$stage_dir/usr/share/bastion/extension" -type f -exec chmod 0644 {} +
fi

installed_size=$(du -sk "$stage_dir" | awk '{print $1}')

mkdir -p "$stage_dir/DEBIAN"
chmod 0755 "$stage_dir/DEBIAN"

awk -v ver="$version" -v arch="$arch" -v size="$installed_size" '
    {
        gsub(/@VERSION@/, ver)
        gsub(/@ARCH@/, arch)
        gsub(/@INSTALLED_SIZE@/, size)
        print
    }
' "$SCRIPT_DIR/control.in" > "$stage_dir/DEBIAN/control"
chmod 0644 "$stage_dir/DEBIAN/control"

for script in prerm postinst postrm; do
    install -m 0755 "$REPO_ROOT/packaging/scripts/$script" "$stage_dir/DEBIAN/$script"
done

mkdir -p "$out_dir"
out_deb="$out_dir/bastion_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage_dir" "$out_deb"
echo "Built $out_deb"
