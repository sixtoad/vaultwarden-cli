#!/usr/bin/env bash
# Build vw-setup-helper, the macOS setup helper (docs/design/macos-setup-helper.md §3.2):
# release, arm64, with an Info.plist embedded in __TEXT,__info_plist (CFBundleVersion
# for the downgrade check, §10.4) and the code identifier dev.vaultwarden.setup-helper.
#
#   build-setup-helper.sh OUTPUT-DIR
#
# Writes OUTPUT-DIR/vw-setup-helper. The version is Cargo.toml's [package] version,
# so the helper and the provider of one commit carry the same one. Signing:
#   MACOS_SIGNING_IDENTITY unset  ad hoc (local checks; the pkg then needs
#                                 --allow-development-signature and stays unsigned)
#   MACOS_SIGNING_IDENTITY set    that Developer ID Application identity, hardened
#                                 runtime, secure timestamp, no entitlements
#                                 (CI, after scripts/ci-macos-signing.sh setup;
#                                 MACOS_SIGNING_KEYCHAIN names its keychain)
# It never installs, loads or runs the helper as root.
set -euo pipefail
if [[ "$(uname -s)" != Darwin ]]; then
    echo "The setup helper is built on macOS only." >&2
    exit 1
fi
[[ $# -eq 1 ]] || { echo "usage: $0 OUTPUT-DIR" >&2; exit 64; }
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
package="$root/macos-setup-helper"
mkdir -p "$1"
output="$(cd -- "$1" && pwd -P)"
binary="$output/vw-setup-helper"
if [[ -e "$binary" || -L "$binary" ]]; then
    echo "Refusing to replace $binary; choose a fresh output directory." >&2
    exit 1
fi
version="$(sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]] \
    || { echo "Cargo.toml [package] version '$version' is malformed" >&2; exit 1; }

work="$(mktemp -d "${TMPDIR:-/tmp}/setup-helper.XXXXXX")"
trap 'rm -rf "$work"' EXIT
plist="$work/Info.plist"
/usr/bin/plutil -create xml1 "$plist"
for entry in 'CFBundleIdentifier:dev.vaultwarden.setup-helper' 'CFBundleName:vw-setup-helper' \
    'CFBundleInfoDictionaryVersion:6.0' "CFBundleShortVersionString:$version" "CFBundleVersion:$version" \
    'LSMinimumSystemVersion:14.0'; do
    /usr/bin/plutil -insert "${entry%%:*}" -string "${entry#*:}" "$plist"
done
/usr/bin/plutil -lint "$plist" >/dev/null

swift build --package-path "$package" -c release --arch arm64 --product vw-setup-helper \
    -Xswiftc -warnings-as-errors \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker "$plist"
bin_path="$(swift build --package-path "$package" -c release --arch arm64 --show-bin-path)"
cp "$bin_path/vw-setup-helper" "$work/vw-setup-helper"

identity="${MACOS_SIGNING_IDENTITY:-}"
if [[ -n "$identity" ]]; then
    keychain=()
    [[ -n "${MACOS_SIGNING_KEYCHAIN:-}" ]] && keychain=(--keychain "$MACOS_SIGNING_KEYCHAIN")
    /usr/bin/codesign --force --sign "$identity" ${keychain[@]+"${keychain[@]}"} --options runtime --timestamp \
        --identifier dev.vaultwarden.setup-helper "$work/vw-setup-helper"
else
    /usr/bin/codesign --force --sign - --identifier dev.vaultwarden.setup-helper "$work/vw-setup-helper"
fi
/usr/bin/codesign --verify --strict "$work/vw-setup-helper"
[[ "$(/usr/bin/lipo -archs "$work/vw-setup-helper")" == arm64 ]] || { echo "vw-setup-helper is not arm64-only" >&2; exit 1; }
reported="$("$work/vw-setup-helper" --version)"
[[ "$reported" == "$version" ]] || { echo "embedded Info.plist reports '$reported', expected $version" >&2; exit 1; }
install -m 0755 "$work/vw-setup-helper" "$binary"
printf 'Built %s (%s, %s)\n' "$binary" "$version" "$([[ -n "$identity" ]] && printf 'signed with %s' "$identity" || printf 'ad hoc')"
