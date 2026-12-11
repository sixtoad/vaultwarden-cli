#!/usr/bin/env bash
# The setup helper's checks that need no root and no device (design §11.1): the
# caller, authorization, rights, request and status tests with fakes, then an
# ad hoc build with its embedded Info.plist. Never loads or runs the helper as root.
#   test-macos-setup-helper.sh [EVIDENCE-DIR]
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
if [[ "$(uname -s)" != Darwin ]]; then
    echo "The setup helper tests need macOS (Security.framework, XPC)." >&2
    exit 1
fi
evidence="${1:-$(mktemp -d "${TMPDIR:-/tmp}/setup-helper-evidence.XXXXXX")}"
mkdir -p "$evidence"
evidence="$(cd -- "$evidence" && pwd -P)"
package="$root/macos-setup-helper"
swift test --package-path "$package" -Xswiftc -warnings-as-errors 2>&1 | tee "$evidence/swift-test.log"
swift build --package-path "$package" -c release --product vw-setup-probe -Xswiftc -warnings-as-errors 2>&1 | tee "$evidence/probe-build.log"
MACOS_SIGNING_IDENTITY='' bash "$root/scripts/build-setup-helper.sh" "$evidence/helper" 2>&1 | tee "$evidence/helper-build.log"
helper="$evidence/helper/vw-setup-helper"
details="$(/usr/bin/codesign -dv "$helper" 2>&1)"
grep -qx 'Identifier=dev.vaultwarden.setup-helper' <<<"$details" \
    || { echo "vw-setup-helper does not carry identifier dev.vaultwarden.setup-helper" >&2; exit 1; }
status=0; "$helper" >/dev/null 2>&1 || status=$?
[[ $status -eq 64 ]] || { echo "vw-setup-helper without a mode exited $status, expected 64" >&2; exit 1; }
if [[ $(id -u) -ne 0 ]]; then
    status=0; "$helper" --pkg-postinstall >/dev/null 2>&1 || status=$?
    [[ $status -eq 1 ]] || { echo "--pkg-postinstall as a user exited $status, expected 1" >&2; exit 1; }
fi
printf 'Setup helper checks passed. Device checks: docs/macos-setup-helper-device-checks.md\nEvidence: %s\n' "$evidence"
