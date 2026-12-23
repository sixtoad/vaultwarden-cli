#!/usr/bin/env bash
# Build the Linux setup helper (#110, docs/design/linux-setup-helper.md §6) for
# scripts/package-linux-deb.py, on x86-64 Linux:
#   build-linux-setup-helper.sh OUTPUT-DIRECTORY   writes OUTPUT-DIRECTORY/vw-setup-helper
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
output=${1:?Usage: build-linux-setup-helper.sh OUTPUT-DIRECTORY}
mkdir -p "$output"
output=$(cd "$output" && pwd)
cd "$repo"
cargo build --release --locked -p vw-linux-setup-helper
install -m 0755 "${CARGO_TARGET_DIR:-target}/release/vw-setup-helper" "$output/vw-setup-helper"
