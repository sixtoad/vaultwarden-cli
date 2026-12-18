#!/usr/bin/env bash
# Install test of vaultwarden-access_<V>_amd64.deb (#110, docs/design/linux-setup-helper.md
# §4.2, §14.1). Run as root in a disposable Ubuntu 24.04 container, never on a
# workstation: it installs and purges the package with apt.
#   docker run --rm -v "$PWD:/src:ro" -v "$DEBDIR:/deb:ro" ubuntu:24.04 \
#     bash /src/scripts/test-linux-deb.sh /deb/vaultwarden-access_<V>_amd64.deb
# Checks every §4.2 path with its owner and mode, that the helper files are absent
# (L3), the polkit actions (pkaction), the vwagents group, that no unit is enabled
# and nothing started, that /usr/bin links resolve, that every ELF finds its
# libraries, and that purge leaves nothing of the package behind.
# pass only echoes, so `test && pass || fail` is if-then-else here.
# shellcheck disable=SC2015
set -euo pipefail
deb=${1:?Usage: test-linux-deb.sh PACKAGE.deb}
[[ $(id -u) == 0 && -f /.dockerenv || $(id -u) == 0 && -f /run/.containerenv ]] ||
  { echo 'refusing: run as root inside a disposable container' >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive
failures=0
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }
pass() { echo "ok: $*"; }

V=$(dpkg-deb -f "$deb" Version)
lib=/usr/lib/vaultwarden-access
dir=$lib/$V

if ! apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update; then
  mirror=${APT_FALLBACK_MIRROR:-https://mirrors.edge.kernel.org/ubuntu/}
  echo "Ubuntu package hosts unreachable; switching apt to $mirror"
  sed -E -i "s#https?://([a-z0-9-]+\.)?(archive|security)\.ubuntu\.com/ubuntu/?#${mirror}#g" /etc/apt/sources.list.d/ubuntu.sources
  apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update
fi
# Test tools only; the package's own Depends come from apt resolving the .deb.
apt-get install -y --no-install-recommends dbus-daemon desktop-file-utils
apt-get install -y --no-install-recommends "$deb"

expect() { # PATH TYPE OWNER MODE
  local actual
  if ! actual=$(stat -c '%F %U:%G %a' -- "$1" 2>/dev/null); then fail "$1 missing"; return; fi
  [[ $actual == "$2 $3 $4" ]] && pass "$1 $actual" || fail "$1 is '$actual', expected '$2 $3 $4'"
}
for path in "$lib" "$dir" "$dir/companion"; do expect "$path" directory root:root 755; done
for name in vaultwarden-accessd vw-access vaultwarden-access-exec vaultwarden-cli; do
  expect "$dir/$name" 'regular file' root:root 755
done
expect "$dir/companion/companion_slice" 'regular file' root:root 755
expect "$dir/companion/bundle.json" 'regular file' root:root 644
for path in /usr/lib/systemd/user/vaultwarden-accessd.service \
  /usr/share/polkit-1/actions/dev.vaultwarden.access.setup.policy \
  /usr/lib/sysusers.d/vaultwarden-access.conf \
  /usr/share/applications/dev.vaultwarden.companionSlice.desktop; do
  expect "$path" 'regular file' root:root 644
done
for name in vw-setup-helper-agents vw-setup-helper-disruptive; do
  [[ ! -e $dir/$name ]] && pass "$dir/$name absent until L3" || fail "$dir/$name present"
done
[[ -z $(find "$lib" ! -user root -o ! -group root -o -perm /7022) ]] &&
  pass "everything under $lib is root:root with no group/other write or special bit" ||
  fail "$(find "$lib" ! -user root -o ! -group root -o -perm /7022)"

for name in vw-access vaultwarden-cli; do
  expect "/usr/bin/$name" 'symbolic link' root:root 777
  [[ $(readlink -f "/usr/bin/$name") == "$dir/$name" && -x /usr/bin/$name ]] &&
    pass "/usr/bin/$name -> $dir/$name" || fail "/usr/bin/$name resolves to $(readlink -f "/usr/bin/$name")"
done

grep -qxF "ExecStart=$dir/vaultwarden-accessd --state-root %h/.local/share/vaultwarden-access/provider" \
  /usr/lib/systemd/user/vaultwarden-accessd.service && pass 'unit ExecStart is the versioned provider' ||
  fail 'unit ExecStart'
[[ $(grep -v '^#' /usr/lib/sysusers.d/vaultwarden-access.conf) == 'g vwagents -' ]] &&
  pass 'sysusers declares g vwagents -' || fail 'sysusers content'
group=$(getent group vwagents || true)
gid=$(cut -d: -f3 <<<"$group")
[[ -n $group && $gid -lt 1000 ]] && pass "system group $group" || fail "vwagents group: '$group'"
desktop-file-validate /usr/share/applications/dev.vaultwarden.companionSlice.desktop &&
  pass 'desktop file validates' || fail 'desktop-file-validate'

# Nothing enabled or started: no wants link anywhere, the global state is not
# enabled, and no provider process runs.
links=$(find /etc/systemd /usr/lib/systemd -name 'vaultwarden-accessd.service' ! -path /usr/lib/systemd/user/vaultwarden-accessd.service)
[[ -z $links ]] && pass 'no unit links' || fail "unit links: $links"
state=$(systemctl --global is-enabled vaultwarden-accessd.service 2>&1 || true)
[[ $state == disabled ]] && pass 'unit globally disabled' || fail "global unit state: $state"
running=$(grep -lx 'vaultwarden-acc.*' /proc/[0-9]*/comm 2>/dev/null || true)
[[ -z $running ]] && pass 'no provider process' || fail "running: $running"

# The manual flow from /usr/lib: the commands run through the links, and the
# provider accepts its root-owned helper (L1, §4.3) when run as another user.
for name in vw-access vaultwarden-cli; do
  out=$("/usr/bin/$name" --version 2>&1) && pass "$name --version: $out" || fail "$name --version: $out"
done
report=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$dir/vaultwarden-accessd" --check-host 2>&1 || true)
helper=$(grep -o '"name":"helper_installation","status":"[a-z]*","detail":"[^"]*"' <<<"$report" || true)
[[ $helper == *'"status":"pass"'* ]] && pass "check-host as nobody: $helper" ||
  fail "check-host helper_installation: ${helper:-absent} (report: $report)"

# Every ELF resolves its libraries with only the package's Depends installed.
while IFS= read -r -d '' file; do
  [[ $(head -c 4 "$file" | od -An -c | tr -d ' ') == '177ELF' ]] || continue
  if out=$(ldd "$file" 2>&1); then
    grep -q 'not found' <<<"$out" && fail "$file: $(grep 'not found' <<<"$out" | tr '\n' ' ')"
  elif ! grep -q 'not a dynamic executable' <<<"$out"; then
    fail "ldd $file: $out"
  fi
done < <(find "$lib" -type f -print0)
pass 'ldd checked every ELF'

# pkaction asks polkitd over the system bus; the bus activates polkitd.
mkdir -p /run/dbus
dbus-daemon --system --fork
for action in agents disruptive; do
  out=$(pkaction --verbose --action-id "dev.vaultwarden.access.setup.$action" 2>&1) || { fail "pkaction $action: $out"; continue; }
  grep -qF "org.freedesktop.policykit.exec.path -> $dir/vw-setup-helper-$action" <<<"$out" &&
    pass "pkaction lists dev.vaultwarden.access.setup.$action" || fail "pkaction $action: $out"
done
listed=$(pkaction | grep -c '^dev\.vaultwarden\.access\.' || true)
[[ $listed == 2 ]] && pass 'exactly two package actions' || fail "$listed package actions"
kill "$(cat /run/dbus/pid)" 2>/dev/null || true

apt-get purge -y vaultwarden-access
for path in "$lib" /usr/bin/vw-access /usr/bin/vaultwarden-cli \
  /usr/lib/systemd/user/vaultwarden-accessd.service \
  /usr/share/polkit-1/actions/dev.vaultwarden.access.setup.policy \
  /usr/lib/sysusers.d/vaultwarden-access.conf \
  /usr/share/applications/dev.vaultwarden.companionSlice.desktop /usr/share/doc/vaultwarden-access; do
  [[ ! -e $path && ! -L $path ]] && pass "purged $path" || fail "$path survives purge"
done
! dpkg-query -W -f '${db:Status-Status}' vaultwarden-access 2>/dev/null | grep -qv not-installed &&
  pass 'package not installed' || fail 'dpkg still records the package'
# The group stays (§15.2): agent accounts of L3 may still be members.
getent group vwagents >/dev/null && pass 'vwagents group kept after purge' || fail 'vwagents group removed'

if ((failures)); then echo "$failures check(s) failed" >&2; exit 1; fi
echo 'all package checks passed'
