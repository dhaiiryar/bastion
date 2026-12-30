#!/usr/bin/env bash
set -euo pipefail

MIN_ALIGN=16384
CHECK_ZIP_ALIGN=0
INPUTS=()

for arg in "$@"; do
  if [[ "$arg" == "--check-zip-align" ]]; then
    CHECK_ZIP_ALIGN=1
  else
    INPUTS+=("$arg")
  fi
done

if [[ ${#INPUTS[@]} -lt 1 ]]; then
  echo "Usage: $0 [--check-zip-align] <apk|aab|so|dir> [...]" >&2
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

  python3 - "$archive" "$dest" "$CHECK_ZIP_ALIGN" "$MIN_ALIGN" "$WORK_DIR/zip-pass.log" <<'PY'
import pathlib
import struct
import sys
import zipfile

archive = pathlib.Path(sys.argv[1])
dest = pathlib.Path(sys.argv[2]).resolve()
check_zip_align = sys.argv[3] == "1"
min_align = int(sys.argv[4])
zip_log_path = pathlib.Path(sys.argv[5])
is_apk = archive.name.endswith(".apk")
found = 0
with zipfile.ZipFile(archive, "r") as zf, open(archive, "rb") as raw_fp:
    for info in zf.infolist():
        if info.is_dir() or not info.filename.endswith(".so"):
            continue
        if check_zip_align and is_apk:
            if info.compress_type != zipfile.ZIP_STORED:
                raise SystemExit(
                    f"FAIL: {archive}!{info.filename} is compressed (type {info.compress_type}); expected ZIP_STORED"
                )
            raw_fp.seek(info.header_offset)
            lfh = raw_fp.read(30)
            if len(lfh) != 30 or lfh[:4] != b"PK\x03\x04":
                raise SystemExit(f"FAIL: {archive}!{info.filename} has invalid local file header")
            fname_len, extra_len = struct.unpack("<HH", lfh[26:30])
            data_offset = info.header_offset + 30 + fname_len + extra_len
            if data_offset % min_align != 0:
                raise SystemExit(
                    f"FAIL: {archive}!{info.filename} data offset {hex(data_offset)} is not 16 KB aligned"
                )
            with open(zip_log_path, "a", encoding="utf-8") as zlog:
                zlog.write(f"ZIP-PASS: {archive}!{info.filename} (stored, offset {hex(data_offset)})\n")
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
for input in "${INPUTS[@]}"; do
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

if [[ -f "$WORK_DIR/zip-pass.log" ]]; then
  cat "$WORK_DIR/zip-pass.log"
fi
echo "All ${#SO_ENTRIES[@]} shared libraries meet 16 KB (0x4000) ELF alignment."
