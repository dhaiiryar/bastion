#!/usr/bin/env bash
set -euo pipefail

# Smoke-tests Bastion's native libraries on a 16 KB page-size kernel emulator
# (API 35 google_apis_ps16k). Expects a booted adb emulator and QA APKs under
# qa-apks/, as downloaded by the Android Emulator QA workflow.

DEBUG_APK="${DEBUG_APK:-qa-apks/android/app/build/outputs/apk/standard/debug/app-standard-debug.apk}"
TEST_APK="${TEST_APK:-qa-apks/android/app/build/outputs/apk/androidTest/standard/debug/app-standard-debug-androidTest.apk}"
QA_OUT_DIR="${QA_OUT_DIR:-qa-out-ps16k}"

mkdir -p "$QA_OUT_DIR"

# The ps16k image can report sys.boot_completed while system_server is still settling or restarting;
# wait for PackageManager before installing or starting instrumentation so early Broken pipe/process crashes
# are not reported as a native-library failure.
wait_for_package_manager() {
  local attempt
  for attempt in $(seq 1 60); do
    if adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -q '^1$' \
      && adb shell cmd package path android >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  return 1
}

dump_diagnostics() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    adb logcat -d -b all -v threadtime > "$QA_OUT_DIR/logcat-ps16k.log" 2>&1 || true
    adb shell dumpsys activity > "$QA_OUT_DIR/dumpsys-activity.txt" 2>&1 || true
  fi
}
trap dump_diagnostics EXIT

if ! wait_for_package_manager; then
  echo "FAIL: emulator package manager did not become ready within 120s" >&2
  adb shell getprop sys.boot_completed > "$QA_OUT_DIR/boot-completed.txt" 2>&1 || true
  exit 1
fi

PAGE_SIZE="$(adb shell getconf PAGE_SIZE | tr -d '\r')"
echo "PAGE_SIZE=${PAGE_SIZE}" | tee "$QA_OUT_DIR/page-size.txt"
if [ "$PAGE_SIZE" != "16384" ]; then
  echo "FAIL: expected 16384-byte kernel page size on ps16k image, got '${PAGE_SIZE}'" >&2
  exit 1
fi

adb logcat -c || true
adb install -r -g "$DEBUG_APK"
adb install -r -g "$TEST_APK"
adb shell am instrument -w \
  -e class app.bastion.mobile.Phase0SpikeInstrumentedTest#uniffiBridgeAllCapabilitiesWork \
  app.bastion.mobile.test/androidx.test.runner.AndroidJUnitRunner | tee "$QA_OUT_DIR/uniffi-ps16k.log"
grep -q "OK (" "$QA_OUT_DIR/uniffi-ps16k.log"
