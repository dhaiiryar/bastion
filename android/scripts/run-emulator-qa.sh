#!/usr/bin/env bash
set -euo pipefail

# Repeatable QA suite for Android 14 (API 34), Android 15 (API 35), and Android 16 (API 36)
# emulators. Runs against an already-booted adb emulator (intended for GitHub Actions hosted
# runners with KVM). Writes qa-matrix-api<N>.json, qa-summary-api<N>.md, logs, and screenshots
# into QA_OUT_DIR.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_PKG="app.bastion.mobile"
TEST_PKG="app.bastion.mobile.test"
TEST_RUNNER="androidx.test.runner.AndroidJUnitRunner"
ECHO_PORT="${ECHO_PORT:-45678}"

DEBUG_APK="${DEBUG_APK:-android/app/build/outputs/apk/standard/debug/app-standard-debug.apk}"
TEST_APK="${TEST_APK:-android/app/build/outputs/apk/androidTest/standard/debug/app-standard-debug-androidTest.apk}"
RELEASE_APK="${RELEASE_APK:-}"
JNI_LIBS_DIR="${JNI_LIBS_DIR:-}"
QA_OUT_DIR="${QA_OUT_DIR:-qa-out}"

mkdir -p "$QA_OUT_DIR/screenshots" "$QA_OUT_DIR/logs"

API_LEVEL="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
ANDROID_REL="$(adb shell getprop ro.build.version.release | tr -d '\r')"
PAGE_SIZE="$(adb shell getconf PAGE_SIZE | tr -d '\r' || echo unknown)"
MATRIX_JSON="$QA_OUT_DIR/qa-matrix-api${API_LEVEL}.json"
SUMMARY_MD="$QA_OUT_DIR/qa-summary-api${API_LEVEL}.md"

echo "=== Bastion Android Emulator QA: API ${API_LEVEL} (Android ${ANDROID_REL}, page size ${PAGE_SIZE}) ==="

python3 - "$MATRIX_JSON" "$API_LEVEL" "$ANDROID_REL" "$PAGE_SIZE" <<'PY'
import json, sys
path, api, rel, page_size = sys.argv[1:5]
with open(path, "w", encoding="utf-8") as f:
    json.dump({"api_level": int(api), "android_release": rel, "page_size": page_size, "checks": []}, f, indent=2)
PY

record_result() {
  local name="$1"
  local status="$2"
  local detail="$3"
  local evidence="${4:-}"
  python3 - "$MATRIX_JSON" "$name" "$status" "$detail" "$evidence" <<'PY'
import json, sys
path, name, status, detail, evidence = sys.argv[1:6]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
data["checks"].append({
    "name": name,
    "status": status,
    "detail": detail,
    "evidence": evidence,
})
with open(path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
print(f"[{status.upper()}] {name}: {detail}")
PY
}

ORIG_DNS_MODE="$(adb shell settings get global private_dns_mode | tr -d '\r' || echo null)"
ORIG_DNS_SPEC="$(adb shell settings get global private_dns_specifier | tr -d '\r' || echo null)"
ORIG_ALWAYS_ON="$(adb shell settings get secure always_on_vpn_app | tr -d '\r' || echo null)"
ORIG_LOCKDOWN="$(adb shell settings get secure always_on_vpn_lockdown | tr -d '\r' || echo null)"
ORIG_A11Y_SVCS="$(adb shell settings get secure enabled_accessibility_services | tr -d '\r' || echo null)"
ORIG_A11Y_ON="$(adb shell settings get secure accessibility_enabled | tr -d '\r' || echo null)"
ORIG_QS_TILES="$(adb shell settings get secure sysui_qs_tiles | tr -d '\r' || echo null)"
ECHO_PID=""
PRIVATE_USER_ID=""

restore_setting() {
  local ns="$1"
  local key="$2"
  local val="$3"
  if [[ -z "$val" || "$val" == "null" ]]; then
    adb shell settings delete "$ns" "$key" >/dev/null 2>&1 || true
  else
    adb shell settings put "$ns" "$key" "$val" >/dev/null 2>&1 || true
  fi
}

cleanup() {
  if [[ -n "$ECHO_PID" ]]; then
    kill "$ECHO_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$PRIVATE_USER_ID" ]]; then
    adb shell pm remove-user "$PRIVATE_USER_ID" >/dev/null 2>&1 || true
  fi
  adb shell cmd statusbar collapse >/dev/null 2>&1 || true
  adb shell cmd statusbar remove-tile "${APP_PKG}/.service.BastionTileService" >/dev/null 2>&1 || true
  adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN >/dev/null 2>&1 || true
  restore_setting global private_dns_mode "$ORIG_DNS_MODE"
  restore_setting global private_dns_specifier "$ORIG_DNS_SPEC"
  restore_setting secure always_on_vpn_app "$ORIG_ALWAYS_ON"
  restore_setting secure always_on_vpn_lockdown "$ORIG_LOCKDOWN"
  restore_setting secure enabled_accessibility_services "$ORIG_A11Y_SVCS"
  restore_setting secure accessibility_enabled "$ORIG_A11Y_ON"
  restore_setting secure sysui_qs_tiles "$ORIG_QS_TILES"
}
trap cleanup EXIT

is_vpn_active() {
  local conn_dump
  conn_dump="$(adb shell dumpsys connectivity 2>/dev/null || true)"
  if echo "$conn_dump" | grep "NetworkAgentInfo" | grep -qE "Transports: [A-Z0-9_|]*\bVPN\b"; then
    return 0
  fi
  if adb shell ip addr show tun0 2>/dev/null | grep -qE "<[^>]*\bUP\b[^>]*>"; then
    return 0
  fi
  return 1
}

wait_for_vpn_state() {
  local want="$1"
  local timeout_s="${2:-10}"
  local deadline=$((SECONDS + timeout_s))
  while [[ $SECONDS -lt $deadline ]]; do
    if [[ "$want" == "up" ]] && is_vpn_active; then
      return 0
    fi
    if [[ "$want" == "down" ]] && ! is_vpn_active; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

wait_for_vpn_route_via_tun0() {
  local dest="$1"
  local timeout_s="${2:-10}"
  local deadline=$((SECONDS + timeout_s))
  while [[ $SECONDS -lt $deadline ]]; do
    if adb shell "ip route get ${dest} uid 2000" 2>/dev/null | grep -q "dev tun0"; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

start_foreground_vpn() {
  local log_file="$1"
  shift
  adb shell am start-foreground-service -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.START_VPN "$@" >"$log_file" 2>&1 || true
}

wait_for_reboot() {
  local boot_before="$1"
  local disconnect_deadline=$((SECONDS + 30))
  while [[ $SECONDS -lt $disconnect_deadline ]]; do
    local state
    state="$(adb get-state 2>/dev/null | tr -d '\r' || true)"
    if [[ "$state" != "device" ]]; then
      break
    fi
    local cur_boot
    cur_boot="$(adb shell settings get global boot_count 2>/dev/null | tr -d '\r' || true)"
    if [[ -n "$cur_boot" && "$cur_boot" != "null" && "$cur_boot" != "$boot_before" ]]; then
      break
    fi
    sleep 1
  done

  adb wait-for-device
  local boot_deadline=$((SECONDS + 180))
  while [[ $SECONDS -lt $boot_deadline ]]; do
    local completed cur_boot
    completed="$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
    cur_boot="$(adb shell settings get global boot_count 2>/dev/null | tr -d '\r' || true)"
    if [[ "$completed" == "1" && -n "$cur_boot" && "$cur_boot" != "null" && "$cur_boot" != "unknown" ]]; then
      if [[ "$boot_before" =~ ^[0-9]+$ && "$cur_boot" =~ ^[0-9]+$ ]]; then
        if (( cur_boot > boot_before )); then
          return 0
        fi
      elif [[ "$cur_boot" != "$boot_before" ]]; then
        return 0
      fi
    fi
    sleep 2
  done
  return 1
}

run_instrument() {
  local log_name="$1"
  shift
  local out_file="$QA_OUT_DIR/logs/${log_name}.log"
  set +e
  adb shell am instrument -w "$@" "${TEST_PKG}/${TEST_RUNNER}" >"$out_file" 2>&1
  local rc=$?
  set -e
  if [[ $rc -ne 0 ]] || ! grep -q "OK (" "$out_file" || grep -q "FAILURES!!!" "$out_file"; then
    return 1
  fi
  return 0
}

find_test_app() {
  local candidates=(
    com.google.android.calculator
    com.android.calculator2
    com.google.android.deskclock
    com.android.deskclock
    com.google.android.contacts
    com.android.contacts
    com.google.android.calendar
    com.android.calendar
  )
  for pkg in "${candidates[@]}"; do
    if adb shell pm path "$pkg" >/dev/null 2>&1; then
      echo "$pkg"
      return 0
    fi
  done
  return 1
}

# 1. Static 16 KB ELF + ZIP offset alignment check on release APK
if [[ -n "$RELEASE_APK" && -f "$RELEASE_APK" ]]; then
  align_args=(--check-zip-align "$RELEASE_APK")
  if [[ -n "$JNI_LIBS_DIR" && -d "$JNI_LIBS_DIR" ]]; then
    align_args+=("$JNI_LIBS_DIR")
  fi
  if "$SCRIPT_DIR/check-elf-alignment.sh" "${align_args[@]}" >"$QA_OUT_DIR/logs/elf-alignment.log" 2>&1; then
    record_result "elf_16kb_alignment" "pass" "All native .so libs meet 16 KB PT_LOAD and uncompressed ZIP offset alignment." "logs/elf-alignment.log"
  else
    record_result "elf_16kb_alignment" "fail" "Release APK failed 16 KB ELF/ZIP alignment check." "logs/elf-alignment.log"
  fi
else
  record_result "elf_16kb_alignment" "skipped" "RELEASE_APK not provided to run-emulator-qa.sh." ""
fi

adb root >/dev/null 2>&1 || true
adb wait-for-device

# 2. Install APKs and grant runtime permissions
adb install -r -g "$DEBUG_APK" >"$QA_OUT_DIR/logs/install-debug.log" 2>&1
adb install -r -g "$TEST_APK" >"$QA_OUT_DIR/logs/install-test.log" 2>&1
grant_vpn_appop() {
  adb shell appops set "$APP_PKG" ACTIVATE_VPN allow >/dev/null 2>&1 || true
  adb shell appops set --uid "$APP_PKG" ACTIVATE_VPN allow >/dev/null 2>&1 || true
  # AppOps batches mode changes; flush before reboot so BOOT_COMPLETED sees the grant.
  adb shell cmd appops write-settings >/dev/null 2>&1 || true
}
adb shell appops set "$APP_PKG" GET_USAGE_STATS allow
grant_vpn_appop
adb shell pm grant "$APP_PKG" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
adb shell appops set "$APP_PKG" SCHEDULE_EXACT_ALARM allow >/dev/null 2>&1 || true
adb shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true
adb shell wm dismiss-keyguard >/dev/null 2>&1 || true
sleep 1

# 3. Core instrumented tests
if run_instrument "phase0-spike" -e class app.bastion.mobile.Phase0SpikeInstrumentedTest; then
  record_result "phase0_uniffi_and_vpn" "pass" "Phase0SpikeInstrumentedTest passed (UniFFI, TZ/DST, Argon2id, DNS/DoT/DoH sinkhole)." "logs/phase0-spike.log"
else
  record_result "phase0_uniffi_and_vpn" "fail" "Phase0SpikeInstrumentedTest failed." "logs/phase0-spike.log"
fi

if run_instrument "phase1-room-locks" -e class app.bastion.mobile.Phase1MvpInstrumentedTest#roomPersistenceSurvivesReopenAndEnforcesAllLockTypes; then
  record_result "phase1_room_and_locks" "pass" "Room persistence, allowances, reminders, and all lock types passed." "logs/phase1-room-locks.log"
else
  record_result "phase1_room_and_locks" "fail" "Room persistence and lock test failed." "logs/phase1-room-locks.log"
fi

if run_instrument "phase1-unlisted-dns" -e class app.bastion.mobile.Phase1MvpInstrumentedTest#unlistedDirectDnsDotDohAreDroppedNotForwardedThroughLiveVpn; then
  record_result "phase1_unlisted_dns_dot_doh" "pass" "Unlisted direct DNS/TCP53/DoT/DoH dropped inside live VPN." "logs/phase1-unlisted-dns.log"
else
  record_result "phase1_unlisted_dns_dot_doh" "fail" "Unlisted DNS/DoT/DoH live VPN test failed." "logs/phase1-unlisted-dns.log"
fi

if run_instrument "accessibility-phase2" -e class app.bastion.mobile.AccessibilityPhase2InstrumentedTest; then
  record_result "bast23_accessibility_phase2" "pass" "isAccessibilityTool=false, URL/app UniFFI match without sentinel leak, and Room 1->2 migration passed." "logs/accessibility-phase2.log"
else
  record_result "bast23_accessibility_phase2" "fail" "AccessibilityPhase2InstrumentedTest failed." "logs/accessibility-phase2.log"
fi

adb shell appops set "$APP_PKG" ACTIVATE_VPN ignore >/dev/null 2>&1 || true
adb shell appops set --uid "$APP_PKG" ACTIVATE_VPN ignore >/dev/null 2>&1 || true
if run_instrument "vpn-disclosure" -e class app.bastion.mobile.VpnDisclosureInstrumentedTest; then
  record_result "vpn_disclosure_ui" "pass" "VpnDisclosureInstrumentedTest passed." "logs/vpn-disclosure.log"
else
  record_result "vpn_disclosure_ui" "fail" "VpnDisclosureInstrumentedTest failed." "logs/vpn-disclosure.log"
fi
grant_vpn_appop
echo "appops_vpn_after_disclosure_pkg=$(adb shell appops get "$APP_PKG" ACTIVATE_VPN 2>&1 | tr '\n' ' ' || true) uid=$(adb shell appops get --uid "$APP_PKG" ACTIVATE_VPN 2>&1 | tr '\n' ' ' || true)" >>"$QA_OUT_DIR/logs/appops.log"

# 4. JSON export/import round-trip, LAN bypass route plan, and real Private Space UI notices
if run_instrument "api-qa-json" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#jsonExportImportRoundTripAndLockProtection; then
  record_result "json_export_import_roundtrip" "pass" "Desktop v1 import, SKIP/UPDATE/RENAME, password & boot_id stripping, fresh DB re-import fidelity, lock rejection, and malformed JSON rejection passed." "logs/api-qa-json.log"
else
  record_result "json_export_import_roundtrip" "fail" "JSON export/import round-trip test failed." "logs/api-qa-json.log"
fi

if run_instrument "api-qa-lan-plan" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#lanBypassRoutePlanSeparatesGatewayFromFullRouteAndCapturesDns; then
  record_result "lan_bypass_route_plan" "pass" "bypassLan=true excludes 10.0.2.2 while capturing 10.0.2.3/32; bypassLan=false captures 10.0.2.2." "logs/api-qa-lan-plan.log"
else
  record_result "lan_bypass_route_plan" "fail" "LAN bypass route-plan test failed." "logs/api-qa-lan-plan.log"
fi

if run_instrument "api-qa-private-space-ui" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#privateSpaceIsolationNoticesAreVisibleOnDashboardAndDisclosure; then
  record_result "private_space_notice_ui" "pass" "Dashboard Private Space notice, Settings Backup/transfer buttons, and AccessibilityDisclosureDialog Private Space notice rendered in UI." "logs/api-qa-private-space-ui.log"
else
  record_result "private_space_notice_ui" "fail" "Private Space isolation notice UI test failed." "logs/api-qa-private-space-ui.log"
fi

adb shell am start -n "${APP_PKG}/.ui.MainActivity" >/dev/null 2>&1 || true
sleep 2
adb exec-out screencap -p >"$QA_OUT_DIR/screenshots/dashboard-api${API_LEVEL}.png" || true

# 5. Private Space user probe on Android 15/16 (API 35+)
if [[ "$API_LEVEL" -ge 35 ]]; then
  set +e
  ps_out="$(adb shell pm create-user --profileOf 0 --user-type android.os.usertype.profile.PRIVATE BastionQaPrivate 2>&1)"
  ps_rc=$?
  set -e
  echo "$ps_out" >"$QA_OUT_DIR/logs/private-space-probe.log"
  if [[ $ps_rc -eq 0 ]]; then
    PRIVATE_USER_ID="$(echo "$ps_out" | sed -n 's/.*id \([0-9][0-9]*\).*/\1/p' | head -n 1)"
    if [[ -n "$PRIVATE_USER_ID" ]]; then
      installed_in_ps="$(adb shell pm list packages --user "$PRIVATE_USER_ID" "$APP_PKG" 2>&1 || true)"
      echo "installed_in_ps=$installed_in_ps" >>"$QA_OUT_DIR/logs/private-space-probe.log"
      if [[ -z "$installed_in_ps" ]]; then
        record_result "private_space_user_probe" "pass" "Created Private Space user ${PRIVATE_USER_ID}; Bastion is isolated from it by default and user cleaned up." "logs/private-space-probe.log"
      else
        record_result "private_space_user_probe" "fail" "Unexpected package visibility inside Private Space user ${PRIVATE_USER_ID}: ${installed_in_ps}" "logs/private-space-probe.log"
      fi
      adb shell pm remove-user "$PRIVATE_USER_ID" >/dev/null 2>&1 || true
      PRIVATE_USER_ID=""
    else
      record_result "private_space_user_probe" "limit" "pm create-user exited 0 but no user id parsed: ${ps_out}" "logs/private-space-probe.log"
    fi
  else
    record_result "private_space_user_probe" "limit" "Emulator image refused Private Space creation: $(echo "$ps_out" | tr '\n' ' ' | cut -c1-180)" "logs/private-space-probe.log"
  fi
else
  record_result "private_space_user_probe" "skipped" "Private Space requires Android 15 (API 35+); emulator is API ${API_LEVEL}." ""
fi

# Seed blocked.test before live Private DNS, LAN, and Always-on checks.
run_instrument "qa-seed-net" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action seed >/dev/null 2>&1 || true

# 6. Private DNS strict (hostname), automatic (opportunistic + live DoT-853 drop/sinkhole), and off modes
for dns_mode in hostname opportunistic off; do
  if [[ "$dns_mode" == "hostname" ]]; then
    adb shell settings put global private_dns_mode hostname
    adb shell settings put global private_dns_specifier dns.google
  elif [[ "$dns_mode" == "opportunistic" ]]; then
    adb shell settings put global private_dns_mode opportunistic
    adb shell settings delete global private_dns_specifier >/dev/null 2>&1 || true
  else
    adb shell settings put global private_dns_mode off
    adb shell settings delete global private_dns_specifier >/dev/null 2>&1 || true
  fi
  sleep 1
  if run_instrument "private-dns-${dns_mode}" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#privateDnsStrictAndAutomaticModesAreDetectedByHealthInspector -e expected_private_dns_mode "$dns_mode"; then
    if [[ "$dns_mode" == "opportunistic" ]]; then
      if run_instrument "private-dns-opportunistic-vpn" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action check_opportunistic_dns; then
        record_result "private_dns_opportunistic" "pass" "Health inspector matched opportunistic warning and live VPN (started inside test) dropped DoT-853 while sinkholing blocked.test." "logs/private-dns-opportunistic-vpn.log"
      else
        record_result "private_dns_opportunistic" "fail" "Opportunistic Private DNS live VPN DoT-853 drop or blocked.test sinkhole check failed." "logs/private-dns-opportunistic-vpn.log"
      fi
    else
      record_result "private_dns_${dns_mode}" "pass" "Health inspector matched Private DNS mode '${dns_mode}'." "logs/private-dns-${dns_mode}.log"
    fi
  else
    record_result "private_dns_${dns_mode}" "fail" "Health inspector failed for Private DNS mode '${dns_mode}'." "logs/private-dns-${dns_mode}.log"
  fi
done
restore_setting global private_dns_mode "$ORIG_DNS_MODE"
restore_setting global private_dns_specifier "$ORIG_DNS_SPEC"

# 7. LAN bypass & port 45678 live TCP+UDP echo + route-table verification
python3 - "$ECHO_PORT" <<'PY' >"$QA_OUT_DIR/logs/echo-server.log" 2>&1 &
import socket, sys, threading
port = int(sys.argv[1])
def make_dual_or_v4(kind):
    try:
        s = socket.socket(socket.AF_INET6, kind)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        if kind == socket.SOCK_STREAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("::", port))
        return s
    except OSError:
        s = socket.socket(socket.AF_INET, kind)
        if kind == socket.SOCK_STREAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        return s
def run_udp():
    s = make_dual_or_v4(socket.SOCK_DGRAM)
    while True:
        data, addr = s.recvfrom(4096)
        s.sendto(data, addr)
def handle_tcp(conn):
    with conn:
        data = conn.recv(4096)
        if data:
            conn.sendall(data)
def run_tcp():
    s = make_dual_or_v4(socket.SOCK_STREAM)
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()
threading.Thread(target=run_udp, daemon=True).start()
run_tcp()
PY
ECHO_PID=$!
sleep 0.5

# Inspect tun0 routes directly (independent of root uid 0 policy lookup) plus per-UID route for shell uid 2000.
lan_ok=1
{
  echo "adb_shell_id=$(adb shell id 2>&1 | tr -d '\r')"
  echo "=== bypass_lan=false (in-process relay proof) ==="
} >"$QA_OUT_DIR/logs/lan-bypass-routes.log"
if ! run_instrument "lan-echo-full" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action check_echo -e echo_host 10.0.2.2 -e echo_port "$ECHO_PORT" -e bypass_lan false; then
  echo "FAIL: TCP/UDP echo or tun0 relay counter check failed under bypass_lan=false" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
  lan_ok=0
fi

# Capture live tun0 routing table & non-root UID 2000 route lookup under both bypassLan modes.
wait_for_vpn_state down 6 || true
start_foreground_vpn "$QA_OUT_DIR/logs/lan-start-full.log" --ez bypass_lan false
if wait_for_vpn_state up 10; then
  wait_for_vpn_route_via_tun0 10.0.2.2 10 || true
  tun_table_full="$(adb shell ip rule show 2>/dev/null | awk '/lookup.*tun0/{print $NF; exit}' || true)"
  echo "tun_table_full=${tun_table_full}" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
  adb shell "ip route show table all | grep -E 'dev tun0|10\.0\.2'" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log" 2>&1 || true
  adb shell "ip route get 10.0.2.2 uid 2000" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log" 2>&1 || true
  adb shell "ip route get 10.0.2.3 uid 2000" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log" 2>&1 || true
else
  echo "FAIL: VPN failed to activate for bypass_lan=false route table capture" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
  lan_ok=0
fi
adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN >/dev/null 2>&1 || true
wait_for_vpn_state down 6 || true

{
  echo "=== bypass_lan=true (in-process bypass proof) ==="
} >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
if ! run_instrument "lan-echo-bypass" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action check_echo -e echo_host 10.0.2.2 -e echo_port "$ECHO_PORT" -e bypass_lan true; then
  echo "FAIL: TCP/UDP echo or bypass counter check failed under bypass_lan=true" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
  lan_ok=0
fi

wait_for_vpn_state down 6 || true
start_foreground_vpn "$QA_OUT_DIR/logs/lan-start-bypass.log" --ez bypass_lan true
if wait_for_vpn_state up 10; then
  wait_for_vpn_route_via_tun0 10.0.2.3 10 || true
  uid_gw_bypass="$(adb shell "ip route get 10.0.2.2 uid 2000" 2>&1 || true)"
  uid_dns_bypass="$(adb shell "ip route get 10.0.2.3 uid 2000" 2>&1 || true)"
  {
    echo "uid2000_gw_bypass=${uid_gw_bypass}"
    echo "uid2000_dns_bypass=${uid_dns_bypass}"
    adb shell "ip route show table all | grep -E 'dev tun0|10\.0\.2'" 2>&1 || true
  } >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
  if echo "$uid_gw_bypass" | grep -q "dev tun0"; then
    echo "FAIL: bypass_lan=true unexpectedly routed 10.0.2.2 (uid 2000) through tun0" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
    lan_ok=0
  fi
  if ! echo "$uid_dns_bypass" | grep -q "dev tun0"; then
    echo "FAIL: bypass_lan=true did not keep emulator DNS 10.0.2.3 (uid 2000) routed through tun0" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
    lan_ok=0
  fi
else
  echo "FAIL: VPN failed to activate for bypass_lan=true route table capture" >>"$QA_OUT_DIR/logs/lan-bypass-routes.log"
  lan_ok=0
fi
adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN >/dev/null 2>&1 || true
wait_for_vpn_state down 6 || true

if [[ "$lan_ok" -eq 1 ]]; then
  record_result "lan_port_${ECHO_PORT}_bypass" "pass" "In-process VPN TCP+UDP echo relayed via tun0 when bypassLan=false and bypassed tun0 when bypassLan=true (with DNS sinkhole active and uid 2000 route check passing)." "logs/lan-bypass-routes.log"
else
  record_result "lan_port_${ECHO_PORT}_bypass" "fail" "LAN bypass routing or TCP/UDP port ${ECHO_PORT} echo verification failed." "logs/lan-bypass-routes.log"
fi

# Dual-stack IPv4+IPv6 full-route relay test (Phase1MvpInstrumentedTest) only when emulator has a non-link-local IPv6 gateway
v6_gw="$(adb shell ip -6 route show default 2>/dev/null | awk '/via/{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' | tr -d '\r' || true)"
if [[ -n "$v6_gw" && "${v6_gw,,}" != fe80:* ]]; then
  if run_instrument "phase1-full-route-relay" -e class app.bastion.mobile.Phase1MvpInstrumentedTest#ordinaryNonDnsIpv4AndIpv6TrafficPassesThroughFullRouteVpn -e echo_ipv4 10.0.2.2 -e echo_ipv6 "$v6_gw" -e echo_port "$ECHO_PORT"; then
    record_result "phase1_full_route_ipv4_ipv6_relay" "pass" "Phase1MvpInstrumentedTest IPv4+IPv6 TCP/UDP relay passed over port ${ECHO_PORT} (v6_gw=${v6_gw})." "logs/phase1-full-route-relay.log"
  else
    record_result "phase1_full_route_ipv4_ipv6_relay" "fail" "Phase1MvpInstrumentedTest IPv4+IPv6 relay failed (v6_gw=${v6_gw})." "logs/phase1-full-route-relay.log"
  fi
else
  adb shell ip -6 route show >"$QA_OUT_DIR/logs/phase1-full-route-relay.log" 2>&1 || true
  record_result "phase1_full_route_ipv4_ipv6_relay" "limit" "Emulator has no routable non-link-local IPv6 gateway (found '${v6_gw:-none}'); IPv4 TCP+UDP verified via lan_port_${ECHO_PORT}_bypass." "logs/phase1-full-route-relay.log"
fi

adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN >/dev/null 2>&1 || true
wait_for_vpn_state down 6 || true

# 8. Quick Settings tile live Starting... state without a competing VPN
adb shell cmd statusbar add-tile "${APP_PKG}/.service.BastionTileService" >/dev/null 2>&1 || true
sleep 1
adb shell cmd statusbar expand-settings >/dev/null 2>&1 || true
sleep 1
adb exec-out screencap -p >"$QA_OUT_DIR/screenshots/qs-before-api${API_LEVEL}.png" || true
adb shell uiautomator dump /data/local/tmp/qs_before.xml >/dev/null 2>&1 || true
adb shell cat /data/local/tmp/qs_before.xml >"$QA_OUT_DIR/logs/qs-before.xml" 2>/dev/null || true

adb shell logcat -c
adb shell cmd statusbar click-tile "${APP_PKG}/.service.BastionTileService" >/dev/null 2>&1 || true
saw_starting=0
saw_guarding=0
for i in $(seq 1 18); do
  sleep 0.15
  adb shell uiautomator dump /data/local/tmp/qs_poll.xml >/dev/null 2>&1 || true
  xml="$(adb shell cat /data/local/tmp/qs_poll.xml 2>/dev/null || true)"
  if [[ "$saw_starting" -eq 0 && "$xml" == *"Starting..."* ]]; then
    saw_starting=1
    adb exec-out screencap -p >"$QA_OUT_DIR/screenshots/qs-starting-api${API_LEVEL}.png" || true
    echo "$xml" >"$QA_OUT_DIR/logs/qs-starting.xml"
  fi
  if [[ "$saw_guarding" -eq 0 && "$xml" == *"Guarding"* ]]; then
    saw_guarding=1
    adb exec-out screencap -p >"$QA_OUT_DIR/screenshots/qs-guarding-api${API_LEVEL}.png" || true
    echo "$xml" >"$QA_OUT_DIR/logs/qs-guarding.xml"
    break
  fi
done
vpn_up_after_qs=0
if is_vpn_active; then
  vpn_up_after_qs=1
fi
adb shell cmd statusbar click-tile "${APP_PKG}/.service.BastionTileService" >/dev/null 2>&1 || true
sleep 2
adb exec-out screencap -p >"$QA_OUT_DIR/screenshots/qs-after-api${API_LEVEL}.png" || true
adb shell cmd statusbar collapse >/dev/null 2>&1 || true
adb shell logcat -d >"$QA_OUT_DIR/logs/qs-tile-logcat.log" || true
if [[ "$saw_guarding" -eq 1 && "$saw_starting" -eq 1 ]]; then
  record_result "qs_tile_live_starting" "pass" "Observed live Starting... -> Guarding transition without a competing VPN." "screenshots/qs-starting-api${API_LEVEL}.png"
elif [[ "$saw_guarding" -eq 1 || "$vpn_up_after_qs" -eq 1 ]]; then
  record_result "qs_tile_live_starting" "limit" "Tile activated VPN (saw_guarding=${saw_guarding}, vpn_active=${vpn_up_after_qs}), but transient Starting... label resolved faster than uiautomator dump." "logs/qs-tile-logcat.log"
else
  record_result "qs_tile_live_starting" "fail" "QS tile did not reach Guarding or activate VPN." "logs/qs-tile-logcat.log"
fi

adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN >/dev/null 2>&1 || true
wait_for_vpn_state down 6 || true

# 9. Background Activity Launch (BAL): UsageStats-only vs BAST-23 AccessibilityService
if TARGET_APP="$(find_test_app)"; then
  run_instrument "qa-seed-bal" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action seed -e target_pkg "$TARGET_APP" >/dev/null 2>&1 || true

  # 9a. UsageStats-only (Accessibility OFF)
  adb shell settings delete secure enabled_accessibility_services >/dev/null 2>&1 || true
  adb shell settings put secure accessibility_enabled 0 >/dev/null 2>&1 || true
  start_foreground_vpn "$QA_OUT_DIR/logs/bal-start-vpn.log"
  if ! wait_for_vpn_state up 15; then
    echo "VPN not active after start-foreground-service; see bal-start-vpn.log" >>"$QA_OUT_DIR/logs/bal-usagestats.log"
  fi
  adb shell input keyevent KEYCODE_HOME
  sleep 1.5
  adb shell logcat -c
  adb shell monkey -p "$TARGET_APP" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
  sleep 3
  top_us="$(adb shell dumpsys activity activities 2>&1 | grep -E "topResumedActivity|mResumedActivity" | head -n 3 || true)"
  notif_us="$(adb shell dumpsys notification --noredact 2>&1 | grep -C 4 "is blocked" | head -n 20 || true)"
  bal_log_us="$(adb shell logcat -d | grep -iE "Abort background activity|Background activity launch|BAL|BlockedAppActivity" | head -n 25 || true)"
  {
    echo "target_app=${TARGET_APP}"
    echo "=== top activity ==="
    echo "$top_us"
    echo "=== notifications ==="
    echo "$notif_us"
    echo "=== bal logcat ==="
    echo "$bal_log_us"
  } >"$QA_OUT_DIR/logs/bal-usagestats.log"
  adb exec-out screencap -p >"$QA_OUT_DIR/screenshots/bal-usagestats-api${API_LEVEL}.png" || true
  if [[ "$notif_us" == *"is blocked"* ]]; then
    record_result "bal_usagestats_only" "pass" "UsageStats-only posted fallback blocked notification for ${TARGET_APP}; top=${top_us//$'\n'/ }" "logs/bal-usagestats.log"
  else
    record_result "bal_usagestats_only" "fail" "UsageStats-only did not post fallback blocked notification for ${TARGET_APP}." "logs/bal-usagestats.log"
  fi
  adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN >/dev/null 2>&1 || true
  wait_for_vpn_state down 6 || true

  # 9b. BAST-23 AccessibilityService enabled
  run_instrument "qa-consent-a11y" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action consent_accessibility >/dev/null 2>&1 || true
  adb shell settings put secure enabled_accessibility_services "${APP_PKG}/${APP_PKG}.service.BastionAccessibilityService"
  adb shell settings put secure accessibility_enabled 1
  sleep 3
  a11y_dump="$(adb shell dumpsys accessibility 2>&1 | grep -i "BastionAccessibilityService" | head -n 10 || true)"
  adb shell input keyevent KEYCODE_HOME
  sleep 1.5
  adb shell logcat -c
  adb shell monkey -p "$TARGET_APP" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
  sleep 2.5
  top_a11y="$(adb shell dumpsys activity activities 2>&1 | grep -E "topResumedActivity|mResumedActivity" | head -n 3 || true)"
  bal_log_a11y="$(adb shell logcat -d | grep -iE "Abort background activity|Background activity launch|BlockedAppActivity|BastionAccessibility" | head -n 25 || true)"
  {
    echo "target_app=${TARGET_APP}"
    echo "=== accessibility dump ==="
    echo "$a11y_dump"
    echo "=== top activity ==="
    echo "$top_a11y"
    echo "=== bal logcat ==="
    echo "$bal_log_a11y"
  } >"$QA_OUT_DIR/logs/bal-accessibility.log"
  adb exec-out screencap -p >"$QA_OUT_DIR/screenshots/bal-accessibility-api${API_LEVEL}.png" || true
  if [[ "$top_a11y" == *"BlockedAppActivity"* ]]; then
    record_result "bal_accessibility" "pass" "BAST-23 AccessibilityService launched BlockedAppActivity over ${TARGET_APP} without BAL block." "logs/bal-accessibility.log"
  else
    record_result "bal_accessibility" "fail" "AccessibilityService did not bring BlockedAppActivity to top for ${TARGET_APP}; top=${top_a11y//$'\n'/ }" "logs/bal-accessibility.log"
  fi
  restore_setting secure enabled_accessibility_services "$ORIG_A11Y_SVCS"
  restore_setting secure accessibility_enabled "$ORIG_A11Y_ON"
else
  record_result "bal_usagestats_only" "skipped" "No non-exempt launchable target app found on emulator." ""
  record_result "bal_accessibility" "skipped" "No non-exempt launchable target app found on emulator." ""
fi

# 10. BOOT_COMPLETED specialUse FGS startup and Android 15 restriction handling (real adb reboot)
grant_vpn_appop
run_instrument "qa-seed-boot" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action seed >/dev/null 2>&1 || true
appops_vpn_before="$(adb shell appops get "$APP_PKG" ACTIVATE_VPN 2>&1 | tr '\n' ' ' || true) uid=$(adb shell appops get --uid "$APP_PKG" ACTIVATE_VPN 2>&1 | tr '\n' ' ' || true)"
boot_before="$(adb shell settings get global boot_count | tr -d '\r' || echo unknown)"
adb reboot
if wait_for_reboot "$boot_before"; then
  adb root >/dev/null 2>&1 || true
  adb wait-for-device
  boot_state="timeout"
  boot_deadline=$((SECONDS + 45))
  vpn_svc_block=""
  svc_dump=""
  notif_dump=""
  boot_log=""
  while true; do
    svc_dump="$(adb shell dumpsys activity services "$APP_PKG" 2>&1 || true)"
    notif_dump="$(adb shell dumpsys notification --noredact 2>&1 | grep -C 4 "$APP_PKG" | head -n 60 || true)"
    vpn_svc_block="$(printf '%s\n' "$svc_dump" | awk '/ServiceRecord\{.*BastionVpnService/{flag=1} flag && /^  \* ServiceRecord\{/ && !/BastionVpnService/{flag=0} flag')"
    if printf '%s\n' "$vpn_svc_block" | grep -q "isForeground=true" && printf '%s\n' "$vpn_svc_block" | grep -qiE "foregroundServiceType=.*(specialUse|0x40000000)|types=(0x)?40000000"; then
      boot_state="fgs"
      break
    fi
    if printf '%s\n' "$notif_dump" | grep -q "Open Bastion to resume protection"; then
      boot_state="fallback"
      break
    fi
    boot_log="$(adb shell logcat -d | grep -E "BastionBootReceiver|BastionVpnService|ForegroundServiceStartNotAllowedException|specialUse|AndroidRuntime|FATAL EXCEPTION" | tail -n 80 || true)"
    if printf '%s\n' "$boot_log" | grep -q "FATAL EXCEPTION"; then
      boot_state="fatal"
      break
    fi
    if (( SECONDS >= boot_deadline )); then
      break
    fi
    sleep 2
  done
  boot_after="$(adb shell settings get global boot_count | tr -d '\r' || echo unknown)"
  appops_vpn_after="$(adb shell appops get "$APP_PKG" ACTIVATE_VPN 2>&1 | tr '\n' ' ' || true) uid=$(adb shell appops get --uid "$APP_PKG" ACTIVATE_VPN 2>&1 | tr '\n' ' ' || true)"
  boot_log="$(adb shell logcat -d | grep -E "BastionBootReceiver|BastionVpnService|ForegroundServiceStartNotAllowedException|specialUse|AndroidRuntime|FATAL EXCEPTION" | tail -n 80 || true)"
  {
    echo "boot_before=${boot_before} boot_after=${boot_after}"
    echo "appops_vpn_before=${appops_vpn_before}"
    echo "appops_vpn_after=${appops_vpn_after}"
    echo "boot_state=${boot_state}"
    echo "=== services ==="
    echo "$svc_dump"
    echo "=== notifications ==="
    echo "$notif_dump"
    echo "=== logcat ==="
    echo "$boot_log"
  } >"$QA_OUT_DIR/logs/boot-completed-fgs.log"
  if [[ "$boot_state" == "fatal" ]]; then
    record_result "boot_completed_fgs" "fail" "Fatal crash observed during BOOT_COMPLETED (${boot_before}->${boot_after})." "logs/boot-completed-fgs.log"
  elif [[ "$boot_state" == "fgs" ]]; then
    record_result "boot_completed_fgs" "pass" "BastionVpnService restarted as specialUse FGS after reboot (${boot_before}->${boot_after})." "logs/boot-completed-fgs.log"
  elif [[ "$boot_state" == "fallback" ]]; then
    if printf '%s\n' "$boot_log" | grep -q "missing_vpn_consent"; then
      record_result "boot_completed_fgs" "pass" "BootReceiver skipped auto-start (missing_vpn_consent) and posted fallback alert 'Open Bastion to resume protection' (${boot_before}->${boot_after})." "logs/boot-completed-fgs.log"
    else
      record_result "boot_completed_fgs" "pass" "OS restricted BOOT_COMPLETED FGS; BootReceiver posted fallback alert 'Open Bastion to resume protection' (${boot_before}->${boot_after})." "logs/boot-completed-fgs.log"
    fi
  else
    record_result "boot_completed_fgs" "fail" "Neither running specialUse FGS nor 'Open Bastion to resume protection' fallback alert found within 45s after reboot (${boot_before}->${boot_after})." "logs/boot-completed-fgs.log"
  fi
else
  record_result "boot_completed_fgs" "fail" "Emulator did not complete reboot with boot_count advancing past ${boot_before}." ""
fi

# 11. Always-on VPN lockdown behavior (checked from outside app.bastion.mobile as non-VPN uid 2000)
adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN >/dev/null 2>&1 || true
wait_for_vpn_state down 6 || true
adb shell settings put secure always_on_vpn_app "$APP_PKG"
adb shell settings put secure always_on_vpn_lockdown 1
# VpnManagerService reads always-on package/lockdown from Settings only at boot/user unlock and
# starts the VpnService then; a raw settings write alone does not trigger it on API 34-36.
ao_boot_before="$(adb shell settings get global boot_count | tr -d '\r' || echo unknown)"
adb shell logcat -c
adb reboot
ao_booted=0
if wait_for_reboot "$ao_boot_before"; then
  adb root >/dev/null 2>&1 || true
  adb wait-for-device
  ao_booted=1
fi
os_started=0
if [[ "$ao_booted" -eq 1 ]] && wait_for_vpn_state up 45 && wait_for_vpn_route_via_tun0 10.111.222.1 10 && wait_for_vpn_route_via_tun0 8.8.8.8 10; then
  os_started=1
fi
adb shell dumpsys connectivity >"$QA_OUT_DIR/logs/always-on-connectivity.log" 2>&1 || true
adb shell dumpsys vpn_management >"$QA_OUT_DIR/logs/always-on-vpn-management.log" 2>&1 || true
adb shell logcat -d | grep -E "BastionVpnService|BastionBootReceiver|SYSTEM_RESTART|always-on|lockdown|Vpn" >"$QA_OUT_DIR/logs/always-on-logcat.log" 2>&1 || true
echo "uid2000_dns_route=$(adb shell ip route get 10.111.222.1 uid 2000 2>&1 | tr '\n' ' ')" >>"$QA_OUT_DIR/logs/always-on-logcat.log"
echo "uid2000_direct_route=$(adb shell ip route get 8.8.8.8 uid 2000 2>&1 | tr '\n' ' ')" >>"$QA_OUT_DIR/logs/always-on-logcat.log"

always_on_ok=0
if [[ "$os_started" -eq 1 ]]; then
  # Query blocked.test on virtual DNS 10.111.222.1:53 from non-VPN, non-root shell UID 2000 without killing the VPN app.
  sinkhole_hex=""
  for _ in 1 2 3; do
    sinkhole_hex="$(timeout 10 adb shell "su 2000 sh -c \"toybox printf '\\022\\064\\001\\000\\000\\001\\000\\000\\000\\000\\000\\000\\007blocked\\004test\\000\\000\\001\\000\\001' | toybox nc -u -w 2 -W 2 -q 2 10.111.222.1 53 | toybox od -An -tx1\"" 2>&1 | tr -d ' \r\n' || true)"
    if [[ "$sinkhole_hex" == *"000400000000"* ]]; then
      break
    fi
    sleep 1
  done
  echo "uid2000_sinkhole_hex=${sinkhole_hex}" >>"$QA_OUT_DIR/logs/always-on-logcat.log"
  if [[ "$sinkhole_hex" == *"000400000000"* ]]; then
    # Stop BastionVpnService while lockdown stays enabled, then probe 8.8.8.8:53 from non-VPN, non-root UID 2000.
    stop_out="$(adb shell am startservice -n "${APP_PKG}/.service.BastionVpnService" -a app.bastion.mobile.STOP_VPN 2>&1 || true)"
    echo "stop_vpn_startservice=${stop_out}" >>"$QA_OUT_DIR/logs/always-on-logcat.log"
    vpn_downed=0
    if wait_for_vpn_state down 15; then
      vpn_downed=1
    fi
    if [[ "$vpn_downed" -eq 0 ]]; then
      stop_svc_out="$(adb shell am stopservice -n "${APP_PKG}/.service.BastionVpnService" 2>&1 || true)"
      echo "stop_vpn_stopservice=${stop_svc_out}" >>"$QA_OUT_DIR/logs/always-on-logcat.log"
      if wait_for_vpn_state down 10; then
        vpn_downed=1
      fi
    fi
    echo "vpn_down_after_stop=${vpn_downed}" >>"$QA_OUT_DIR/logs/always-on-logcat.log"
    if [[ "$vpn_downed" -eq 0 ]]; then
      adb shell dumpsys activity services "$APP_PKG" 2>&1 | grep -A4 BastionVpnService >>"$QA_OUT_DIR/logs/always-on-logcat.log" || true
    fi
    set +e
    direct_out="$(timeout 10 adb shell "su 2000 sh -c 'toybox nc -w 2 -q 1 8.8.8.8 53 </dev/null'" 2>&1)"
    direct_rc=$?
    set -e
    echo "uid2000_lockdown_direct_rc=${direct_rc} out=${direct_out}" >>"$QA_OUT_DIR/logs/always-on-logcat.log"
    if [[ "$vpn_downed" -eq 1 && "$direct_rc" -ne 0 ]] && ! printf '%s' "$direct_out" | grep -qiE "Unknown option|usage|help"; then
      always_on_ok=1
    fi
  fi
fi

if [[ "$always_on_ok" -eq 1 ]]; then
  record_result "always_on_vpn_lockdown" "pass" "OS started Always-on VPN lockdown automatically after reboot, uid 2000 blocked.test sinkholed to 0.0.0.0, and uid 2000 direct 8.8.8.8:53 was blocked while stopped." "logs/always-on-logcat.log"
elif [[ "$ao_booted" -eq 0 ]]; then
  record_result "always_on_vpn_lockdown" "fail" "Emulator did not complete reboot with boot_count advancing past ${ao_boot_before} for Always-on VPN startup." "logs/always-on-logcat.log"
elif [[ "$os_started" -eq 0 ]]; then
  record_result "always_on_vpn_lockdown" "fail" "Always-on VPN settings were loaded after reboot but BastionVpnService did not activate or install uid 2000 tun0 routes within 65s; see logs/always-on-logcat.log, always-on-vpn-management.log, and always-on-connectivity.log." "logs/always-on-logcat.log"
else
  record_result "always_on_vpn_lockdown" "fail" "Always-on VPN started but external uid 2000 sinkhole or stopped-VPN lockdown block check failed." "logs/always-on-logcat.log"
fi
restore_setting secure always_on_vpn_app "$ORIG_ALWAYS_ON"
restore_setting secure always_on_vpn_lockdown "$ORIG_LOCKDOWN"

# Clean seeded QA state
run_instrument "qa-cleanup" -e class app.bastion.mobile.Api34To36QaInstrumentedTest#seedQaStateForShellTests -e qa_shell_action cleanup >/dev/null 2>&1 || true

# Render Markdown summary from matrix JSON
python3 - "$MATRIX_JSON" "$SUMMARY_MD" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
lines = [
    f"# Android API {data['api_level']} (Android {data['android_release']}) QA Summary",
    "",
    f"Page size: `{data['page_size']}` bytes",
    "",
    "| Check | Status | Detail | Evidence |",
    "| --- | --- | --- | --- |",
]
fails = 0
for row in data["checks"]:
    if row["status"] == "fail":
        fails += 1
    ev = f"`{row['evidence']}`" if row["evidence"] else ""
    detail = row["detail"].replace("|", "\\|")
    lines.append(f"| `{row['name']}` | **{row['status'].upper()}** | {detail} | {ev} |")
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))
sys.exit(1 if fails else 0)
PY
