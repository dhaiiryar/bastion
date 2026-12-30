#!/usr/bin/env bash
set -euo pipefail

# Smoke-tests Bastion's native libraries on a 16 KB page-size kernel emulator
# (API 35 google_apis_ps16k). Expects a booted adb emulator and QA APKs under
# qa-apks/, as downloaded by the Android Emulator QA workflow.

DEBUG_APK="${DEBUG_APK:-qa-apks/android/app/build/outputs/apk/standard/debug/app-standard-debug.apk}"
TEST_APK="${TEST_APK:-qa-apks/android/app/build/outputs/apk/androidTest/standard/debug/app-standard-debug-androidTest.apk}"
QA_OUT_DIR="${QA_OUT_DIR:-qa-out-ps16k}"

mkdir -p "$QA_OUT_DIR"

PAGE_SIZE="$(adb shell getconf PAGE_SIZE | tr -d '\r')"
echo "PAGE_SIZE=${PAGE_SIZE}" | tee "$QA_OUT_DIR/page-size.txt"
if [ "$PAGE_SIZE" != "16384" ]; then
  echo "FAIL: expected 16384-byte kernel page size on ps16k image, got '${PAGE_SIZE}'" >&2
  exit 1
fi

adb install -r -g "$DEBUG_APK"
adb install -r -g "$TEST_APK"
adb shell am instrument -w \
  -e class app.bastion.mobile.Phase0SpikeInstrumentedTest#uniffiBridgeAllCapabilitiesWork \
  app.bastion.mobile.test/androidx.test.runner.AndroidJUnitRunner | tee "$QA_OUT_DIR/uniffi-ps16k.log"
grep -q "OK (" "$QA_OUT_DIR/uniffi-ps16k.log"
