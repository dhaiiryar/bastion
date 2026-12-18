#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)

usage() {
    cat <<'EOF'
Usage: build-rpm.sh [OPTIONS]

Options:
  --version <ver>            Package version (default: workspace version in Cargo.toml)
  --arch <x86_64|aarch64>    RPM target architecture (default: host uname -m)
  --bin-dir <dir>            Directory containing compiled binaries (default: target/release)
  --extension-dir <dir>      Directory containing built extension chrome/firefox dirs (default: extension/dist)
  --allow-missing-extension  Allow building package when extension dist is absent
  --dist <dist_tag>          Optional RPM dist tag (default: empty)
  --out-dir <dir>            Output directory for .rpm file (default: dist)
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
            echo "build-rpm.sh: unsupported architecture '$1' (expected x86_64 or aarch64)" >&2
            exit 1
            ;;
    esac
}

version=""
arch=""
bin_dir="$REPO_ROOT/target/release"
extension_dir="$REPO_ROOT/extension/dist"
allow_missing_extension=0
dist_tag=""
out_dir="$REPO_ROOT/dist"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || { echo "build-rpm.sh: --version requires an argument" >&2; exit 1; }
            version="$2"
            shift 2
            ;;
        --arch)
            [ "$#" -ge 2 ] || { echo "build-rpm.sh: --arch requires an argument" >&2; exit 1; }
            arch="$2"
            shift 2
            ;;
        --bin-dir)
            [ "$#" -ge 2 ] || { echo "build-rpm.sh: --bin-dir requires an argument" >&2; exit 1; }
            bin_dir="$2"
            shift 2
            ;;
        --extension-dir)
            [ "$#" -ge 2 ] || { echo "build-rpm.sh: --extension-dir requires an argument" >&2; exit 1; }
            extension_dir="$2"
            shift 2
            ;;
        --allow-missing-extension)
            allow_missing_extension=1
            shift
            ;;
        --dist)
            [ "$#" -ge 2 ] || { echo "build-rpm.sh: --dist requires an argument" >&2; exit 1; }
            dist_tag="$2"
            shift 2
            ;;
        --out-dir)
            [ "$#" -ge 2 ] || { echo "build-rpm.sh: --out-dir requires an argument" >&2; exit 1; }
            out_dir="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "build-rpm.sh: unknown option '$1'" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "build-rpm.sh: rpmbuild not found in PATH" >&2
    exit 1
fi

if [ -z "$version" ]; then
    version=$(parse_workspace_version)
    if [ -z "$version" ]; then
        echo "build-rpm.sh: failed to parse workspace version from Cargo.toml" >&2
        exit 1
    fi
fi

if [ -z "$arch" ]; then
    arch=$(uname -m)
fi
arch=$(normalize_arch "$arch")

for bin in bastiond bastionctl bastion-nmh bastion-gui libpam_bastion.so; do
    if [ ! -f "$bin_dir/$bin" ]; then
        echo "build-rpm.sh: missing required binary '$bin_dir/$bin'" >&2
        exit 1
    fi
done

has_extension=0
if [ -d "$extension_dir/chrome" ] && [ -d "$extension_dir/firefox" ]; then
    has_extension=1
elif [ "$allow_missing_extension" -eq 0 ]; then
    echo "build-rpm.sh: extension directory '$extension_dir' must contain chrome and firefox subdirectories (or pass --allow-missing-extension)" >&2
    exit 1
else
    echo "build-rpm.sh: warning: extension dist missing under '$extension_dir'; continuing without extension" >&2
fi

topdir=$(mktemp -d)
cleanup() {
    rm -rf "$topdir"
}
trap cleanup EXIT INT TERM

mkdir -p "$topdir/BUILD" "$topdir/RPMS" "$topdir/SOURCES" "$topdir/SPECS" "$topdir/SRPMS" "$topdir/prebuilt"

for bin in bastiond bastionctl bastion-nmh bastion-gui libpam_bastion.so; do
    cp -a "$bin_dir/$bin" "$topdir/prebuilt/$bin"
done

cp "$SCRIPT_DIR/bastion.spec" "$topdir/SPECS/bastion.spec"

set -- \
    -bb \
    --target "$arch" \
    --define "_topdir $topdir" \
    --define "_bastion_prebuilt_dir $topdir/prebuilt" \
    --define "_bastion_packaging_dir $REPO_ROOT/packaging" \
    --define "bastion_version $version" \
    --define "debug_package %{nil}"

if [ -n "$dist_tag" ]; then
    set -- "$@" --define "dist $dist_tag"
else
    set -- "$@" --define "dist %{nil}"
fi

if [ "$has_extension" -eq 1 ]; then
    mkdir -p "$topdir/extension"
    cp -a "$extension_dir/chrome" "$topdir/extension/chrome"
    cp -a "$extension_dir/firefox" "$topdir/extension/firefox"
    set -- "$@" --define "_bastion_extension_dir $topdir/extension"
fi

rpmbuild "$@" "$topdir/SPECS/bastion.spec"

mkdir -p "$out_dir"
rpm_found=0
for rpm_file in "$topdir/RPMS/$arch"/*.rpm "$topdir/RPMS"/*.rpm; do
    [ -f "$rpm_file" ] || continue
    cp "$rpm_file" "$out_dir/"
    echo "Built $out_dir/$(basename "$rpm_file")"
    rpm_found=1
done

if [ "$rpm_found" -eq 0 ]; then
    echo "build-rpm.sh: rpmbuild succeeded but no .rpm file was produced" >&2
    exit 1
fi
