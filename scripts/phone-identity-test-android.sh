#!/usr/bin/env bash
# Phone identity device test on an Android phone over USB (phase M1, design
# docs/design/mobile-guided-pairing.md §10.1). Run it on the Mac or a Linux
# desktop. It installs a separate test app, runs a throwaway provider on
# loopback, and removes both at the end. The companion app on the phone and
# its keys are not touched.
#
# Usage: scripts/phone-identity-test-android.sh <phone-identity-test.apk> [results-dir]
#   ANDROID_SERIAL=<serial>  which phone, when several are connected
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/phone-identity-test-common.sh
. "$repo/scripts/phone-identity-test-common.sh"
refuse_automation
if [ $# -lt 1 ] || [ ! -f "$1" ]; then
  cat >&2 <<'TEXT'
usage: scripts/phone-identity-test-android.sh <phone-identity-test.apk> [results-dir]
Get the APK from the "Android approval client" job of the pull request's CI run:
  gh run download <run-id> --name phone-identity-test-apk --dir <new-folder>
TEXT
  exit 2
fi
enter_private_directory "$@"
apk=$1
package=dev.vaultwarden.companionSlice.identitytest
activity=dev.vaultwarden.companionslice.IdentityTestActivity
installed=
reversed=

# Whether the test app is on the phone. A failing adb counts as yes.
present() {
  adb shell pm list packages "$package" > "$private/packages" 2>/dev/null || return 0
  tr -d '\r' < "$private/packages" > "$private/packages.txt"
  grep -qxF "package:$package" "$private/packages.txt"
}
platform_cleanup() {
  local port
  if [ -n "$installed" ]; then
    echo 'Removing the test app from the phone.'
    adb uninstall "$package" >/dev/null 2>&1 || true
    if present; then echo 'Remove the app "Phone identity test" from the phone by hand.'; fi
  fi
  for port in $reversed; do adb reverse --remove "tcp:$port" >/dev/null 2>&1 || true; done
}
keep_failure_hint() { :; }
unreachable_hint() {
  echo '    Check the USB cable, then press Ctrl-C and run this script again.'
}

need adb 'Install the Android platform tools.'
need python3 'Install Python 3.'
# Only the test app's id is ever installed: an APK with the companion's own id
# could replace the companion on the phone.
python3 - "$apk" "$package" <<'PY' || die 'This APK is not the phone identity test app.'
import sys, zipfile
try: manifest = zipfile.ZipFile(sys.argv[1]).read("AndroidManifest.xml")
except (OSError, KeyError, zipfile.BadZipFile): sys.exit(1)
sys.exit(0 if any(sys.argv[2].encode(e) in manifest for e in ("utf-8", "utf-16-le")) else 1)
PY

if [ -z "${ANDROID_SERIAL:-}" ]; then
  adb devices > "$private/devices"
  if grep -q 'unauthorized$' "$private/devices"; then
    die 'The phone has not allowed this computer. Unlock it, accept "Allow USB debugging" and run again.'
  fi
  count=$(grep -c 'device$' "$private/devices" || true)
  [ "$count" -ne 0 ] || die 'No phone found. Connect it by USB and turn on USB debugging in Developer options.'
  [ "$count" -eq 1 ] || die 'Several phones are connected. Set ANDROID_SERIAL to one of them (adb devices).'
fi
prop() { adb shell getprop "$1" | tr -d '\r'; }
sdk=$(prop ro.build.version.sdk)
case "$sdk" in ''|*[!0-9]*) die 'The phone does not answer. Unlock it and check the cable.' ;; esac
[ "$sdk" -ge 30 ] || die "The phone has API level $sdk. The app needs Android 11 (API 30) or later."
case "$(prop ro.product.cpu.abilist64)" in *arm64-v8a*) ;; *) die 'The phone is not arm64.' ;; esac

phone_time=$(adb shell date +%s | tr -d '\r')
case "$phone_time" in ''|*[!0-9]*) skew=unknown ;; *) skew=$((phone_time - $(date +%s))) ;; esac
if [ "$skew" != unknown ] && { [ "$skew" -gt 30 ] || [ "$skew" -lt -30 ]; }; then
  echo "WARNING: the phone's clock differs from this computer's by $skew seconds."
  echo 'The test certificates are new, so a wrong clock can refuse them. Set both clocks to automatic.'
fi

start_results android "${2:-$repo/companion/build/phone-identity-test}"
record "device_model: $(prop ro.product.manufacturer) $(prop ro.product.model)"
record "android: $(prop ro.build.version.release) (API $sdk, patch $(prop ro.build.version.security_patch))"
record "clock_skew_seconds: $skew"
record "apk_sha256: $(python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$apk")"

build_server
# A word every build knows: this server listens on loopback only.
start_server android 127.0.0.1 usb-loopback

install_app() {
  installed=1 # first: an interrupted install may still finish on the phone
  adb install "$apk" >"$private/install.log" 2>&1 \
    || { cat "$private/install.log" >&2; die 'The test app did not install. Some phones ask on their screen first.'; }
}
forward() { # <port>; never takes over a rule that is not this script's
  local before=$reversed
  reversed="$reversed $1"
  adb reverse --no-rebind "tcp:$1" "tcp:$1" >/dev/null || {
    reversed=$before
    die "adb reverse failed for port $1. If an old rule is left, remove it: adb reverse --remove tcp:$1"
  }
}
app_uid() {
  adb shell pm list packages -U "$package" > "$private/uid" 2>/dev/null || true
  local uid
  uid=$(tr -d '\r' < "$private/uid" | sed -n "s/^package:$package uid:\([0-9]*\).*/\1/p")
  echo "${uid:-unknown}"
}
open_app() { adb shell am start -W -n "$package/$activity" >/dev/null || die 'The test app did not start.'; }

if present; then adb uninstall "$package" >/dev/null || die 'An old test app could not be removed.'; fi
install_app
uid_before=$(app_uid)
record "app_uid_before_reinstall: $uid_before"
forward "$PROVIDER_PORT"
forward "$HELPER_PORT"
open_app
echo; echo '>>> 1 of 3. On the phone: tap Run in "Phone identity test".'
wait_for_phase relaunch
sleep 2
adb shell am force-stop "$package"
open_app
echo; echo '>>> 2 of 3. The app was restarted. Tap Run again.'
wait_for_phase reinstall
sleep 2
adb uninstall "$package" >/dev/null || die 'The test app could not be removed.'
installed=
install_app
uid_after=$(app_uid)
record "app_uid_after_reinstall: $uid_after"
# Android keeps Keystore entries per app UID.
if [ "$uid_before" = unknown ] || [ "$uid_after" = unknown ]; then
  record 'app_uid: UNKNOWN, so reinstalled_app_sees_keys does not say whether the old keys were deleted'
elif [ "$uid_before" = "$uid_after" ]; then
  record 'app_uid: SAME, so the reinstalled app would see a key left under it'
else
  record 'app_uid: DIFFERENT, so the reinstalled app could not see a key left under the old one'
fi
open_app
echo; echo '>>> 3 of 3. The app was removed and installed again. Tap Run once more.'
wait_for_phase "done"
# shellcheck disable=SC2034 # read by finish() in the common file
outcome=PASSED
