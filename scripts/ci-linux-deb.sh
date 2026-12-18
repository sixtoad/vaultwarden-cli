#!/usr/bin/env bash
# CI: build vaultwarden-access_<V>_amd64.deb from the Linux desktop release archive,
# lint it (any lintian error fails; overrides in packaging/linux/deb/lintian-overrides)
# and install-test it in a disposable ubuntu:24.04 container (scripts/test-linux-deb.sh).
#   ci-linux-deb.sh companion-linux-development.tar.gz OUTPUT-DIRECTORY
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
archive=${1:?Usage: ci-linux-deb.sh ARCHIVE OUTPUT-DIRECTORY}
output=${2:?Usage: ci-linux-deb.sh ARCHIVE OUTPUT-DIRECTORY}
[[ -f $archive ]] || { echo "no release archive: $archive" >&2; exit 1; }
# docker -v needs an absolute host path.
mkdir -p "$output"
output=$(cd "$output" && pwd)
deb=$(python3 "$repo/scripts/package-linux-deb.py" build --archive "$archive" --output "$output" | tail -n 1)
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
lintian --fail-on error --display-info --show-overrides "$deb"
docker run --rm -v "$repo:/src:ro" -v "$(dirname "$deb"):/deb:ro" ubuntu:24.04 \
  bash /src/scripts/test-linux-deb.sh "/deb/$(basename "$deb")"
