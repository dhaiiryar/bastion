#!/usr/bin/env bash
set -euo pipefail
set +x

OUT_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$OUT_DIR" ]]; then
  echo "Usage: $0 --out-dir <dir>" >&2
  exit 1
fi

MISSING=()
PRESENT=0
for var_name in \
  BASTION_KEYSTORE_BASE64 \
  BASTION_KEYSTORE_PASSWORD \
  BASTION_KEY_ALIAS \
  BASTION_KEY_PASSWORD
do
  val="${!var_name:-}"
  if [[ -n "$val" ]]; then
    PRESENT=$((PRESENT + 1))
  else
    MISSING+=("$var_name")
  fi
done

emit_output() {
  local key="$1"
  local value="$2"
  echo "${key}=${value}"
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    echo "${key}=${value}" >> "$GITHUB_OUTPUT"
  fi
}

if [[ $PRESENT -eq 0 ]]; then
  echo "No Android signing secrets configured; falling back to unsigned verification build." >&2
  emit_output "signed" "false"
  exit 0
fi

if [[ $PRESENT -lt 4 ]]; then
  echo "FAIL: partial Android signing secrets configured; missing: ${MISSING[*]}" >&2
  exit 1
fi

umask 077
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
KEYSTORE_PATH="$OUT_DIR/bastion-release.jks"
rm -f "$KEYSTORE_PATH"

python3 - "$KEYSTORE_PATH" <<'PY'
import base64
import binascii
import os
import pathlib
import sys

raw = os.environ.get("BASTION_KEYSTORE_BASE64", "")
compact = "".join(raw.split())
try:
    decoded = base64.b64decode(compact, validate=True)
except (binascii.Error, ValueError) as exc:
    raise SystemExit(f"FAIL: BASTION_KEYSTORE_BASE64 is not valid base64: {exc}")

if not decoded:
    raise SystemExit("FAIL: decoded Android keystore is empty")

out_path = pathlib.Path(sys.argv[1])
out_path.write_bytes(decoded)
os.chmod(out_path, 0o600)
PY

emit_output "signed" "true"
emit_output "keystore_path" "$KEYSTORE_PATH"
echo "Decoded Android release keystore to $KEYSTORE_PATH (mode 0600)." >&2
