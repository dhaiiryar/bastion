#!/usr/bin/env bash
set -euo pipefail

MIN_ALIGN=16384

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <apk|aab|so|dir> [...]" >&2
  exit 1
fi

if command -v llvm-readelf >/dev/null 2>&1; then
  READELF_BIN="llvm-readelf"
elif command -v readelf >/dev/null 2>&1; then
  READELF_BIN="readelf"
else
  echo "FAIL: llvm-readelf or readelf is required to inspect ELF PT_LOAD alignment." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

SO_ENTRIES=()

extract_archive_sos() {
  local archive="$1"
  local idx="$2"
  local dest="$WORK_DIR/archive-$idx"
  mkdir -p "$dest"

  python3 - "$archive" "$dest" <<'PY'
import pathlib
import sys
import zipfile

archive = pathlib.Path(sys.argv[1])
dest = pathlib.Path(sys.argv[2]).resolve()
found = 0
with zipfile.ZipFile(archive, "r") as zf:
    for info in zf.infolist():
        if info.is_dir() or not info.filename.endswith(".so"):
            continue
        target = (dest / info.filename).resolve()
        if not target.is_relative_to(dest):
            raise SystemExit(f"Unsafe zip entry path in {archive}: {info.filename}")
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info, "r") as src, open(target, "wb") as out:
            out.write(src.read())
        print(f"{archive}!{info.filename}\t{target}")
        found += 1
if found == 0:
    raise SystemExit(f"FAIL: no .so libraries found inside {archive}")
PY
}

archive_index=0
for input in "$@"; do
  if [[ ! -e "$input" ]]; then
    echo "FAIL: path does not exist: $input" >&2
    exit 1
  fi
  if [[ -d "$input" ]]; then
    while IFS= read -r -d '' so_file; do
      SO_ENTRIES+=("${so_file}"$'\t'"${so_file}")
    done < <(find "$input" -type f -name '*.so' -print0 | sort -z)
  elif [[ "$input" == *.apk || "$input" == *.aab ]]; then
    archive_index=$((archive_index + 1))
    extracted="$(extract_archive_sos "$input" "$archive_index")"
    while IFS= read -r line; do
      [[ -n "$line" ]] && SO_ENTRIES+=("$line")
    done <<< "$extracted"
  else
    SO_ENTRIES+=("${input}"$'\t'"${input}")
  fi
done

if [[ ${#SO_ENTRIES[@]} -eq 0 ]]; then
  echo "FAIL: zero .so libraries found to check." >&2
  exit 1
fi

failures=0
for entry in "${SO_ENTRIES[@]}"; do
  label="${entry%%$'\t'*}"
  so_path="${entry#*$'\t'}"

  load_output=""
  if ! load_output="$("$READELF_BIN" -lW "$so_path" 2>&1)"; then
    echo "FAIL: $READELF_BIN failed for $label: $load_output" >&2
    failures=$((failures + 1))
    continue
  fi

  check_result=""
  if ! check_result="$(
    printf '%s\n' "$load_output" | python3 -c '
import sys

label = sys.argv[1]
min_align = int(sys.argv[2])
aligns = []
for line in sys.stdin:
    parts = line.split()
    if parts and parts[0] == "LOAD":
        raw = parts[-1]
        try:
            align = int(raw, 0)
        except ValueError:
            raise SystemExit(f"FAIL: {label} has non-numeric PT_LOAD alignment '\''{raw}'\''")
        aligns.append(align)

if not aligns:
    raise SystemExit(f"FAIL: {label} has no ELF PT_LOAD segments")

bad = [a for a in aligns if a < min_align or (a % min_align) != 0]
if bad:
    bad_hex = ", ".join(hex(a) for a in bad)
    raise SystemExit(
        f"FAIL: {label} has PT_LOAD alignment below 16 KB (0x4000): {bad_hex}"
    )

print(f"PASS: {label} (min PT_LOAD align {hex(min(aligns))})")
' "$label" "$MIN_ALIGN"
  )"; then
    failures=$((failures + 1))
  else
    echo "$check_result"
  fi
done

if [[ $failures -ne 0 ]]; then
  echo "ELF 16 KB alignment check failed for $failures library/libraries." >&2
  exit 1
fi

echo "All ${#SO_ENTRIES[@]} shared libraries meet 16 KB (0x4000) ELF alignment."
