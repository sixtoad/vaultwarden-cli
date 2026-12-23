#!/usr/bin/env bash
# CI: build vaultwarden-access_<V>_amd64.deb from the Linux desktop release archive
# and the setup helper (scripts/build-linux-setup-helper.sh), lint it (any lintian error fails; overrides in packaging/linux/deb/lintian-overrides)
# and install-test it in a disposable ubuntu:24.04 container (scripts/test-linux-deb.sh).
#   ci-linux-deb.sh companion-linux-development.tar.gz SETUP-HELPER OUTPUT-DIRECTORY
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
archive=${1:?Usage: ci-linux-deb.sh ARCHIVE SETUP-HELPER OUTPUT-DIRECTORY}
helper=${2:?Usage: ci-linux-deb.sh ARCHIVE SETUP-HELPER OUTPUT-DIRECTORY}
output=${3:?Usage: ci-linux-deb.sh ARCHIVE SETUP-HELPER OUTPUT-DIRECTORY}
[[ -f $helper ]] || { echo "no setup helper: $helper" >&2; exit 1; }
[[ -f $archive ]] || { echo "no release archive: $archive" >&2; exit 1; }
# docker -v needs an absolute host path.
mkdir -p "$output"
output=$(cd "$output" && pwd)
deb=$(python3 "$repo/scripts/package-linux-deb.py" build --archive "$archive" \
  --setup-helper "$helper" --output "$output" | tail -n 1)
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
lintian --fail-on error --display-info --show-overrides "$deb"
# --init: pkexec refuses to run for children of PID 1, which would be the test itself.
disposable=0
[[ ${GITHUB_ACTIONS:-} == true ]] && disposable=1
docker run --rm --init -e VW_DISPOSABLE_CI="$disposable" -v "$repo:/src:ro" -v "$(dirname "$deb"):/deb:ro" ubuntu:24.04 \
  bash /src/scripts/test-linux-deb.sh "/deb/$(basename "$deb")"
