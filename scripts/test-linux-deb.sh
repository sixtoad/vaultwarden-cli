#!/usr/bin/env bash
# Install test of vaultwarden-access_<V>_amd64.deb (#110, docs/design/linux-setup-helper.md
# §4.2, §14.1). Run as root in a disposable Ubuntu 24.04 container, never on a
# workstation: it installs and purges the package with apt.
#   docker run --rm --init -v "$PWD:/src:ro" -v "$DEBDIR:/deb:ro" ubuntu:24.04 \
#     bash /src/scripts/test-linux-deb.sh /deb/vaultwarden-access_<V>_amd64.deb
# --init matters: without it this script is PID 1 and pkexec refuses its children ("dead
# parents"). VW_DISPOSABLE_CI=1 adds a 20000-level directory tree, which only a throwaway
# machine should hold; ci-linux-deb.sh sets it in GitHub CI.
# Checks every §4.2 path with its owner and mode, the polkit actions (pkaction), the vwagents group, that no unit is enabled
# (no wants link, no systemctl in the maintainer scripts), that /usr/bin links
# resolve, that every ELF finds its libraries in packages the .deb's Depends pull
# in (checked before any test tool is installed), the setup helper run as root
# (scripts/linux-setup-helper-checks.sh), that its drop-ins and accounts survive an
# upgrade, a purge and a reinstall (§4.5), and that purge leaves nothing of the package behind.
# pass only echoes, so `test && pass || fail` is if-then-else here.
# shellcheck disable=SC2015
set -euo pipefail
deb=$(realpath -- "${1:?Usage: test-linux-deb.sh PACKAGE.deb}") # apt needs a path, not a name
[[ $(id -u) == 0 && -f /.dockerenv || $(id -u) == 0 && -f /run/.containerenv ]] ||
  { echo 'refusing: run as root inside a disposable container' >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive
failures=0
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }
pass() { echo "ok: $*"; }
# shellcheck source=scripts/linux-setup-helper-checks.sh
source "$(dirname "$(realpath -- "$0")")/linux-setup-helper-checks.sh"

V=$(dpkg-deb -f "$deb" Version)
lib=/usr/lib/vaultwarden-access
dir=$lib/$V

if ! apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update; then
  # As .github/ci/apt-update.sh, but plain http: ubuntu:24.04 has no
  # ca-certificates, and apt verifies the mirror's signed indexes anyway.
  mirror=${APT_FALLBACK_MIRROR:-http://mirrors.edge.kernel.org/ubuntu/}
  echo "Ubuntu package hosts unreachable; switching apt to $mirror"
  sed -E -i "s#https?://([a-z0-9-]+\.)?(archive|security)\.ubuntu\.com/ubuntu/?#${mirror}#g" /etc/apt/sources.list.d/ubuntu.sources
  apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update
fi
# The package alone first: its Depends come from apt resolving the .deb, and the
# ldd check below runs before any test tool is installed.
apt-get install -y --no-install-recommends "$deb"

# Every ELF resolves its libraries, each from this package or from a package in
# the recursive Depends closure of the .deb (base-image packages that are not in
# it would hide a missing Depends).
closure=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts \
  --no-breaks --no-replaces --no-enhances vaultwarden-access | grep -v '^ ' | tr -d '<>' | sort -u)
owner() { # PATH -> package name, trying the merged-/usr spellings dpkg may record
  local candidate
  for candidate in "$1" "$(realpath -- "$1")" "${1#/usr}" "/usr${1#/usr}"; do
    dpkg-query -S -- "$candidate" 2>/dev/null |
      awk -F: '!/^diversion / && !found {print $1; found = 1} END {exit !found}' && return
  done
  return 0
}
declare -A owners=()
while IFS= read -r -d '' file; do
  [[ $(head -c 4 "$file" | od -An -c | tr -d ' ') == '177ELF' ]] || continue
  if ! out=$(ldd "$file" 2>&1); then
    grep -q 'not a dynamic executable' <<<"$out" || fail "ldd $file: $out"
    continue
  fi
  grep -q 'not found' <<<"$out" && fail "$file: $(grep 'not found' <<<"$out" | tr '\n' ' ')"
  while read -r library; do
    [[ $library == "$lib"/* ]] && continue
    package=$(owner "$library" || true)
    [[ -n $package ]] || { fail "$file: $library belongs to no package"; continue; }
    owners[$package]=1
    grep -qxF "$package" <<<"$closure" || fail "$file: $library is from $package, not in the Depends closure"
  done < <(awk '/=> \//{print $3} /^\t\//{print $1}' <<<"$out")
done < <(find "$lib" -type f -print0)
pass "ldd checked every ELF; libraries from: ${!owners[*]}"

# Test tools only, after the ldd check. cron and at: what an agent schedules must not
# outlive its account. Neither daemon runs here, so nothing scheduled ever starts.
apt-get install -y --no-install-recommends dbus-daemon desktop-file-utils cron at

expect() { # PATH TYPE OWNER MODE
  local actual
  if ! actual=$(stat -c '%F %U:%G %a' -- "$1" 2>/dev/null); then fail "$1 missing"; return; fi
  [[ $actual == "$2 $3 $4" ]] && pass "$1 $actual" || fail "$1 is '$actual', expected '$2 $3 $4'"
}
for path in "$lib" "$dir" "$dir/companion"; do expect "$path" directory root:root 755; done
for name in vaultwarden-accessd vw-access vaultwarden-access-exec vaultwarden-cli \
  vw-setup-helper-agents vw-setup-helper-disruptive; do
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
cmp -s "$dir/vw-setup-helper-agents" "$dir/vw-setup-helper-disruptive" &&
  pass 'both setup helper files have the same bytes' || fail 'the setup helper files differ'
# A link's own mode is always 0777 and never read, so only owners count for links.
unsafe() { find "$lib" \( ! -user root -o ! -group root -o \( ! -type l -perm /7022 \) \) -print; }
[[ -z $(unsafe) ]] &&
  pass "everything under $lib is root:root with no group/other write or special bit" ||
  fail "$(unsafe)"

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

# Nothing enabled or started. The container has no systemd as PID 1, so a
# "no provider process" check would prove nothing; instead: no wants link (or any
# other copy of the unit) anywhere, the global state is not enabled, and no
# maintainer script calls systemctl or the deb-systemd helpers at all.
links=$(find /etc/systemd /usr/lib/systemd -name 'vaultwarden-accessd.service' ! -path /usr/lib/systemd/user/vaultwarden-accessd.service)
[[ -z $links ]] && pass 'no unit links' || fail "unit links: $links"
state=$(systemctl --global is-enabled vaultwarden-accessd.service 2>&1 || true)
[[ $state == disabled ]] && pass 'unit globally disabled' || fail "global unit state: $state"
postinst=/var/lib/dpkg/info/vaultwarden-access.postinst
scripts=$(find /var/lib/dpkg/info -name 'vaultwarden-access.*' \( -name '*.preinst' -o -name '*.postinst' -o -name '*.prerm' -o -name '*.postrm' \))
[[ $scripts == "$postinst" ]] && pass 'postinst is the only maintainer script' || fail "maintainer scripts: $scripts"
! grep -qE 'systemctl|deb-systemd|invoke-rc' "$postinst" && pass 'no maintainer script enables or starts a unit' ||
  fail "postinst calls systemctl: $(grep -nE 'systemctl|deb-systemd|invoke-rc' "$postinst")"

# The manual flow from /usr/lib: the commands run through the links, and the
# provider accepts its root-owned helper (L1, §4.3) when run as another user.
for name in vw-access vaultwarden-cli; do
  out=$("/usr/bin/$name" --version 2>&1) && pass "$name --version: $out" || fail "$name --version: $out"
done
report=$(setpriv --reuid=65534 --regid=65534 --clear-groups "$dir/vaultwarden-accessd" --check-host 2>&1 || true)
# One check object, whatever order its fields are written in.
helper=$(grep -o '{[^{}]*"name":"helper_installation"[^{}]*}' <<<"$report" || true)
[[ $helper == *'"status":"pass"'* ]] && pass "check-host as nobody: $helper" ||
  fail "check-host helper_installation: ${helper:-absent} (report: $report)"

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
helper_through_pkexec "$dir"
kill "$(cat /run/dbus/pid)" 2>/dev/null || true

helper_checks "$dir"
helper_leave_agent "$dir"

# Upgrade to a re-versioned copy of the same package: <V+1> holds the same files,
# every versioned path names it. dpkg must remove <V>, and the links, the unit and
# the policy must name <V+1>.
next=${V%.*}.$((${V##*.} + 1))
work=$(mktemp -d)
dpkg-deb -R "$deb" "$work/root"
mv "$work/root$lib/$V" "$work/root$lib/$next"
for name in vw-access vaultwarden-cli; do
  ln -sfn "../lib/vaultwarden-access/$next/$name" "$work/root/usr/bin/$name"
done
sed -i "s#$lib/$V/#$lib/$next/#g" "$work/root/usr/lib/systemd/user/vaultwarden-accessd.service" \
  "$work/root/usr/share/polkit-1/actions/dev.vaultwarden.access.setup.policy" \
  "$work/root/usr/share/applications/dev.vaultwarden.companionSlice.desktop"
sed -i "s/^Version: .*/Version: $next/" "$work/root/DEBIAN/control"
(cd "$work/root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | xargs -0 md5sum) >"$work/md5sums"
mv "$work/md5sums" "$work/root/DEBIAN/md5sums"
dpkg-deb --root-owner-group -Zxz --build "$work/root" "$work/next.deb" >/dev/null
apt-get install -y --no-install-recommends "$work/next.deb"
[[ $(dpkg-query -W -f '${Version}' vaultwarden-access) == "$next" ]] && pass "upgraded to $next" ||
  fail "installed version after upgrade: $(dpkg-query -W -f '${Version}' vaultwarden-access)"
[[ ! -e $dir && $(find "$lib" -mindepth 1 -maxdepth 1) == "$lib/$next" ]] &&
  pass "upgrade removed $dir, only $lib/$next is left" || fail "after upgrade $lib holds: $(ls -A "$lib")"
for name in vw-access vaultwarden-cli; do
  [[ $(readlink -f "/usr/bin/$name") == "$lib/$next/$name" ]] && "/usr/bin/$name" --version >/dev/null 2>&1 &&
    pass "/usr/bin/$name -> $lib/$next/$name runs" || fail "/usr/bin/$name after upgrade: $(readlink -f "/usr/bin/$name")"
done
grep -qxF "ExecStart=$lib/$next/vaultwarden-accessd --state-root %h/.local/share/vaultwarden-access/provider" \
  /usr/lib/systemd/user/vaultwarden-accessd.service && pass "unit ExecStart names $next after upgrade" ||
  fail 'unit ExecStart after upgrade'
rm -rf "$work"
helper_after_upgrade "$lib/$next"

apt-get purge -y vaultwarden-access
for path in "$lib" /usr/bin/vw-access /usr/bin/vaultwarden-cli \
  /usr/lib/systemd/user/vaultwarden-accessd.service \
  /usr/share/polkit-1/actions/dev.vaultwarden.access.setup.policy \
  /usr/lib/sysusers.d/vaultwarden-access.conf \
  /usr/share/applications/dev.vaultwarden.companionSlice.desktop \
  /usr/share/icons/hicolor/256x256/apps/dev.vaultwarden.companionSlice.png \
  /usr/share/lintian/overrides/vaultwarden-access /usr/share/doc/vaultwarden-access; do
  [[ ! -e $path && ! -L $path ]] && pass "purged $path" || fail "$path survives purge"
done
! dpkg-query -W -f '${db:Status-Status}' vaultwarden-access 2>/dev/null | grep -qv not-installed &&
  pass 'package not installed' || fail 'dpkg still records the package'
helper_after_purge
apt-get install -y --no-install-recommends "$deb"
helper_after_reinstall "$dir"
apt-get purge -y vaultwarden-access
# The group stays (§15.2): agent accounts may still be members.
getent group vwagents >/dev/null && pass 'vwagents group kept after purge' || fail 'vwagents group removed'

if ((failures)); then echo "$failures check(s) failed" >&2; exit 1; fi
echo 'all package checks passed'
