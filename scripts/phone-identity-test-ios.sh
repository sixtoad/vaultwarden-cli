#!/usr/bin/env bash
# Phone identity device test on an iPhone (phase M1, design
# docs/design/mobile-guided-pairing.md §10.1). Run it on the Mac, with the
# iPhone connected by USB and on the same network. It builds a separate test
# app, signs it with your own team, installs it, and runs a throwaway provider
# on the Mac's private address. The companion app on the iPhone and its keys
# are not touched. Use a network you trust: docs/ios-approval-client.md.
#
# Usage: DEVELOPMENT_TEAM=<team id> scripts/phone-identity-test-ios.sh [--keychain-key] [results-dir]
#   --keychain-key             test the COMPANION_IDENTITY_KEYCHAIN_KEY build
#   IDENTITY_TEST_BUNDLE_ID    another bundle id; it must end in .identitytest
#   IDENTITY_TEST_ADDRESS      the Mac's private address, if the script picks the wrong one
#   IDENTITY_TEST_DEVICE       the iPhone's UDID, when several are connected
#   IDENTITY_TEST_UNSIGNED=1   only build the app, unsigned; no phone, no server
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/phone-identity-test-common.sh
. "$repo/scripts/phone-identity-test-common.sh"
unsigned=${IDENTITY_TEST_UNSIGNED:-}
if [ -z "$unsigned" ]; then refuse_automation; fi
[ "$(uname -s)" = Darwin ] || die 'This script needs a Mac with Xcode.'
original=("$@")
conditions=COMPANION_IDENTITY_DEVICE_TEST
key_class=secure_enclave
if [ "${1:-}" = --keychain-key ]; then
  conditions="$conditions COMPANION_IDENTITY_KEYCHAIN_KEY"
  key_class=keychain
  shift
fi
case "${1:-}" in -*) die "Unknown option $1. Read the top of this script." ;; esac
bundle=${IDENTITY_TEST_BUNDLE_ID:-dev.vaultwarden.companionSlice.identitytest}
case "$bundle" in
  *[!A-Za-z0-9.-]*) die 'IDENTITY_TEST_BUNDLE_ID has other characters than letters, digits, dots and hyphens.' ;;
  *?.identitytest) ;;
  *) die 'IDENTITY_TEST_BUNDLE_ID must end in .identitytest, so that it can never be the companion app.' ;;
esac
if [ -z "$unsigned" ]; then
  case "${DEVELOPMENT_TEAM:-}" in
    ''|*[!A-Z0-9]*) die 'Set DEVELOPMENT_TEAM to your 10-character team id (Xcode > Settings > Accounts, or developer.apple.com > Membership).' ;;
  esac
fi
enter_private_directory ${original[@]+"${original[@]}"}

need flutter 'Put Flutter 3.47.7 on PATH.'
need xcodebuild 'Install Xcode.'
need python3 'Install the Xcode command line tools.'
if [ "${COMPANION_IOS_CORE:-}" = absent ]; then
  [ -n "$unsigned" ] || die 'COMPANION_IOS_CORE=absent makes an app that cannot run. Unset it.'
else
  # To a file first: under pipefail an early exit of grep fails the pipe.
  PATH="$HOME/.cargo/bin:$PATH" rustup target list --installed > "$private/targets" 2>/dev/null || true
  grep -qx aarch64-apple-ios "$private/targets" \
    || die 'The Rust target for the iPhone is missing. Run: rustup target add aarch64-apple-ios'
fi

private_address() {
  python3 -c '
import ipaddress, sys
try: a = ipaddress.IPv4Address(sys.argv[1])
except ValueError: sys.exit(1)
nets = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
sys.exit(0 if any(a in ipaddress.ip_network(n) for n in nets) else 1)' "$1"
}
# "<interface> <address>" lines. Only en* interfaces are chosen: a VPN's
# address is not one the iPhone can reach.
addresses=
if [ -z "$unsigned" ]; then
  for interface in $(ifconfig -l | tr ' ' '\n' | sed -n '/^en/p'); do
    candidate=$(ipconfig getifaddr "$interface" 2>/dev/null || true)
    if [ -n "$candidate" ] && private_address "$candidate"; then
      addresses="$addresses$interface $candidate
"
    fi
  done
fi
address=${IDENTITY_TEST_ADDRESS:-}
if [ -n "$unsigned" ]; then
  address=${address:-192.168.0.1}
elif [ -z "$address" ]; then
  address=$(printf '%s' "$addresses" | awk 'NR == 1 { print $2 }')
  [ -n "$address" ] || die 'The Mac has no private network address. Join the same Wi-Fi as the iPhone.'
fi
private_address "$address" || die 'IDENTITY_TEST_ADDRESS must be a private IPv4 address of this Mac.'
interface=$(printf '%s' "$addresses" | awk -v a="$address" '$2 == a { print $1; exit }')
others=$(printf '%s' "$addresses" | awk -v a="$address" '$2 != a { print "        " $2 " (" $1 ")" }')

device=
device_name=
if [ -z "$unsigned" ]; then
  xcrun devicectl list devices --json-output "$private/devices.json" >/dev/null 2>&1 \
    || die 'xcrun devicectl failed. Open Xcode once and let it finish its setup.'
  selected=$(IDENTITY_TEST_DEVICE="${IDENTITY_TEST_DEVICE:-}" python3 - "$private/devices.json" <<'PY'
import json, os, sys
wanted = os.environ["IDENTITY_TEST_DEVICE"]
phones = []
for d in json.load(open(sys.argv[1])).get("result", {}).get("devices", []):
    hardware, link = d.get("hardwareProperties", {}), d.get("connectionProperties", {})
    udid = hardware.get("udid", "")
    if hardware.get("platform") != "iOS" or link.get("pairingState") != "paired" or not udid:
        continue
    if wanted and wanted not in (udid, d.get("identifier")):
        continue
    if not wanted and link.get("tunnelState") == "unavailable":
        continue
    system = d.get("deviceProperties", {}).get("osVersionNumber", "unknown")
    phones.append("%s|%s, iOS %s" % (udid, hardware.get("marketingName", "iPhone"), system))
print("\n".join(phones))
PY
)
  [ -n "$selected" ] || die 'No iPhone found. Connect it by USB, unlock it, tap Trust, and turn on Developer Mode (Settings > Privacy & Security).'
  [ "$(printf '%s\n' "$selected" | wc -l)" -eq 1 ] || die "Several iPhones found. Set IDENTITY_TEST_DEVICE to one UDID:
$selected"
  device=${selected%%|*}
  device_name=${selected#*|}
fi

token=$(/usr/bin/openssl rand -hex 16)
companion="$repo/companion"
generated="$companion/ios/Flutter/Generated.xcconfig"
exported="$companion/ios/Flutter/flutter_export_environment.sh"
derived="$companion/build/phone-identity-test/ios-derived"

# The test's Dart entrypoint and its values go through Flutter's generated
# (ignored) files; put the ordinary ones back, so that a later Xcode build is
# never the test app by accident.
for file in "$generated" "$exported"; do
  if [ -f "$file" ]; then cp -p "$file" "$private/$(basename "$file")"; fi
done
on_phone=
platform_cleanup() {
  for file in "$generated" "$exported"; do
    if [ -f "$private/$(basename "$file")" ]; then cp -p "$private/$(basename "$file")" "$file"; else rm -f "$file"; fi
  done
  [ -z "$unsigned" ] || return 0
  if [ -n "$on_phone" ]; then
    echo '"Identity test" is still on the iPhone, and its test keys may be too. The next run'
    echo 'deletes the keys. If you will not run it again, delete the app; iOS then keeps the keys.'
  fi
  if [ "$outcome" = PASSED ]; then
    rm -rf "$derived"
  elif [ -d "$derived" ]; then
    echo "The build folder holds your team id and device id. Delete it before you share it: $derived"
  fi
  if [ -n "${server_binary:-}" ]; then
    echo "If you allowed \"$(basename "$server_binary")\" in the macOS firewall, remove it:"
    echo 'System Settings > Network > Firewall > Options.'
  fi
}
keep_failure_hint() {
  if [ "$key_class" = secure_enclave ]; then
    echo '    Then run this script again with --keychain-key to test the other key class.'
  fi
}
unreachable_hint() {
  echo "    - This run uses the Mac's address $address (${interface:-interface unknown})."
  if [ -n "$others" ]; then
    echo '      Other addresses of this Mac:'
    echo "$others"
    echo '      To use one: press Ctrl-C and run again with IDENTITY_TEST_ADDRESS=<address>.'
  fi
  echo '    - The iPhone must be on the same network, without a VPN. Guest Wi-Fi often keeps devices apart.'
  echo '    - iPhone: Settings > Privacy & Security > Local Network: turn on "Identity test".'
  echo "    - Mac: System Settings > Network > Firewall: allow \"$(basename "$server_binary")\"."
}

# The app's Info.plist plus the local network text and another name. The
# committed Info.plist is not changed. Not inside the derived data, where Xcode
# keeps an Info.plist of its own.
mkdir -p "$derived"
plist="$companion/build/phone-identity-test/ios-Info.plist"
cp "$companion/ios/Runner/Info.plist" "$plist"
plutil -replace CFBundleDisplayName -string 'Identity test' "$plist"
plutil -replace NSLocalNetworkUsageDescription \
  -string 'The test connects to the test server on your Mac.' "$plist"

if [ -z "$unsigned" ]; then
  start_results ios "${1:-$companion/build/phone-identity-test}"
  record "device: $device_name"
  record "key_class_built: $key_class"
  # The server starts before the build: its certificate pin and CA are compiled
  # into the app, which then refuses any other server.
  build_server
  start_server ios "$address" "$token"
  echo "The test server listens on $address (${interface:-interface unknown}). If macOS asks about incoming connections, allow them."
  endpoint=$(cat "$control/endpoint")
  pin=$(cat "$control/pin")
  ca_sha256=$(cat "$control/ca_sha256")
else
  endpoint="https://$address:$PROVIDER_PORT"
  pin=$(printf '%064d' 0)
  ca_sha256=$pin
fi

echo 'Building the iPhone test app (the first time takes some minutes)...'
cd "$companion"
flutter build ios --config-only --release --no-codesign \
  --target integration_test/phone_identity_device.dart \
  --dart-define="IDENTITY_TEST_SERVER=http://$address:$HELPER_PORT" \
  --dart-define="IDENTITY_TEST_TOKEN=$token" \
  --dart-define="IDENTITY_TEST_COMMIT=$commit" \
  --dart-define="IDENTITY_TEST_ENDPOINT=$endpoint" \
  --dart-define="IDENTITY_TEST_PIN=$pin" \
  --dart-define="IDENTITY_TEST_CA_SHA256=$ca_sha256" \
  --dart-define="IDENTITY_TEST_KEY_CLASS=$key_class" >"$private/flutter.log" 2>&1 \
  || { tail -n 30 "$private/flutter.log" >&2; die 'Flutter could not prepare the build.'; }
settings=(-workspace ios/Runner.xcworkspace -scheme Runner -configuration Release
  -derivedDataPath "$derived"
  "SWIFT_ACTIVE_COMPILATION_CONDITIONS=\$(inherited) $conditions"
  "PRODUCT_BUNDLE_IDENTIFIER=$bundle" "INFOPLIST_FILE=$plist")
if [ -n "$unsigned" ]; then
  settings+=(-destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO)
else
  settings+=(-destination "platform=iOS,id=$device" -allowProvisioningUpdates -allowProvisioningDeviceRegistration
    "DEVELOPMENT_TEAM=$DEVELOPMENT_TEAM" CODE_SIGN_STYLE=Automatic)
fi
log="$derived/xcodebuild.log"
(umask 077 && : > "$log")
xcodebuild "${settings[@]}" build >"$log" 2>&1 || {
  grep -E 'error:' "$log" | sort -u | head -n 10 >&2 || true
  die "The iPhone test app did not build. The full log is $log
Signing problems: open Xcode > Settings > Accounts and check that you are signed in to this team."
}
app="$derived/Build/Products/Release-iphoneos/Runner.app"
[ "$(plutil -extract CFBundleIdentifier raw "$app/Info.plist")" = "$bundle" ] || die 'The built app has the wrong bundle id.'
grep -aq 'companionSlice/identityTest' "$app/Runner" || die 'The built app does not contain the test helper.'
if [ "${COMPANION_IOS_CORE:-}" != absent ]; then
  # As test-ios-companion.sh: Dart finds the linked Rust core by these names.
  nm -gU "$app/Runner" > "$private/symbols" || true
  grep -qE '_frbgen_|_frb_' "$private/symbols" || die 'The built app does not contain the Rust core.'
fi
if [ -n "$unsigned" ]; then
  echo "Built (unsigned, not installable): $app"
else
  record "app_executable_sha256: $(shasum -a 256 "$app/Runner" | cut -d' ' -f1)"
  on_phone=1
  xcrun devicectl device install app --device "$device" "$app" >"$private/install.log" 2>&1 \
    || { tail -n 20 "$private/install.log" >&2; die 'The test app did not install. Unlock the iPhone and run again.'; }
  xcrun devicectl device process launch --device "$device" "$bundle" >"$private/launch.log" 2>&1 \
    || echo 'Open "Identity test" on the iPhone yourself. If iOS does not trust it: Settings > General > VPN & Device Management.'
  echo; echo '>>> 1 of 2. On the iPhone: tap Run in "Identity test". Tap Allow if iOS asks about the local network.'
  echo "    The iPhone's clock must be right: the test certificates are new."
  wait_for_phase relaunch
  echo; echo '>>> 2 of 2. Close the app: swipe it away in the app switcher. Open it again and tap Run.'
  wait_for_phase cleanup
  outcome=PASSED
  # The same tap deletes the test keys. iOS would keep them after an uninstall.
  waited=0
  while [ "$(server_phase)" -lt "$(phase_number "done")" ] && [ "$waited" -lt 30 ]; do
    waited=$((waited + 1))
    sleep 1
  done
  echo
  if grep -q '^phone: cleanup: NOTE test_keys deleted' "$results"; then
    if xcrun devicectl device uninstall app --device "$device" "$bundle" >"$private/uninstall.log" 2>&1; then
      echo 'The app deleted its test keys, and it is removed from the iPhone.'
    else
      echo 'The app deleted its test keys, but it could not be removed. Delete "Identity test" from the iPhone.'
    fi
    on_phone=
  else
    echo 'The app did not say that it deleted its test keys.'
  fi
fi
# shellcheck disable=SC2034 # read by finish() in the common file
outcome=PASSED
