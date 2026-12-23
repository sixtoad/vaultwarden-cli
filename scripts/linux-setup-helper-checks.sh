# shellcheck shell=bash
# The packaged setup helper run as root against the real system tools (#110 L3,
# docs/design/linux-setup-helper.md §6, §14.1). Sourced by scripts/test-linux-deb.sh,
# which defines pass, fail and expect and only runs in a disposable container.
# pass only echoes, so `test && pass || fail` is if-then-else here.
# shellcheck disable=SC2015

helper_receipt=/var/lib/vaultwarden-access/setup-receipt.json

# run NAME EXPECTED-EXIT COMMAND...: sets $out (stdout) and $err.
run() {
  local name=$1 expected=$2 code=0
  shift 2
  out=$("$@" 2>/tmp/helper-stderr) || code=$?
  err=$(</tmp/helper-stderr)
  [[ $code == "$expected" ]] && pass "$name: exit $code ${out:0:300}${err:0:200}" ||
    fail "$name: exit $code, expected $expected; stdout: $out; stderr: $err"
}
holds() { # NAME TEXT PART
  [[ $2 == *"$3"* ]] && pass "$1: $3" || fail "$1: no $3 in: $2"
}
as_sudo() { env -u PKEXEC_UID SUDO_UID="$helper_uid" "$@"; }
as_pkexec() { # PROGRAM VERB JSON
  printf '%s' "$3" | env -u SUDO_UID PKEXEC_UID="$helper_uid" "$1" "$2"
}

# Let the test user through polkit for these actions without a password, and wait until
# polkitd has noticed: `status` through pkexec must run. That run is also the positive
# control of the refusals, which use the same caller, bus and command line.
helper_allow() { # DIRECTORY ACTION...
  local directory=$1 action ready code list=
  shift
  for action; do list+="\"dev.vaultwarden.access.setup.$action\", "; done
  cat >/etc/polkit-1/rules.d/00-vwtest.rules <<RULES
polkit.addRule(function(action, subject) {
  if ([${list%, }].indexOf(action.id) >= 0 && subject.user == "vwtestop") return "yes";
});
RULES
  chmod 0644 /etc/polkit-1/rules.d/00-vwtest.rules
  for action; do
    ready=no
    for _ in {1..50}; do
      code=0
      # In $(...), so that pkexec's parent is never PID 1: it refuses "dead parents".
      out=$("${caller[@]}" pkexec "$directory/vw-setup-helper-$action" status </dev/null 2>/tmp/helper-stderr) || code=$?
      # 0 and 1 are the helper's own, with its report.
      [[ $code -le 1 && $out == *'"schema":"vw-setup-helper.status/1"'* ]] && { ready=yes; break; }
      sleep 0.2
    done
    [[ $ready == yes ]] && pass "pkexec runs the $action program when polkit allows it" ||
      fail "pkexec never ran the $action program: exit $code, stdout: $out, stderr: $(</tmp/helper-stderr)"
  done
}

# 127 is also what pkexec says when it cannot find or run the program, so the text counts.
helper_not_authorized() { # NAME PROGRAM VERB JSON
  run "$1" 127 "${caller[@]}" pkexec "$2" "$3" <<<"$4"
  holds "$1" "$err" 'Not authorized'
}

# Real pkexec, with a rule that answers for the password prompt: the action comes from
# the program's path and PKEXEC_UID is the caller. There is no login session in a
# container, so without the rule the policy must refuse.
helper_through_pkexec() {
  local agents=$1/vw-setup-helper-agents disruptive=$1/vw-setup-helper-disruptive
  useradd --create-home vwtestop
  helper_uid=$(id -u vwtestop)
  local caller=(setpriv --reuid="$helper_uid" --regid="$(id -g vwtestop)" --init-groups)
  helper_not_authorized 'pkexec without an active session' "$agents" agents.prepare '{}'
  [[ ! -e $helper_receipt ]] && pass 'nothing changed' || fail 'a refused pkexec changed something'
  helper_allow "$1" agents
  run 'pkexec agents.prepare' 0 "${caller[@]}" pkexec "$agents" agents.prepare <<<'{}'
  holds 'the operator is the pkexec caller' "$out" "\"name\":\"vwtestop\",\"uid\":$helper_uid"
  helper_not_authorized 'the agents action does not cover the disruptive program' \
    "$disruptive" agent.disable '{"name":"builder","acknowledge":true}'
  helper_allow "$1" agents disruptive
  run 'pkexec agent.disable, nothing to disable' 2 "${caller[@]}" pkexec "$disruptive" agent.disable \
    <<<'{"name":"builder","acknowledge":true}'
  holds 'refusal' "$out" '{"refusal":"not_installed"}'
  rm /etc/polkit-1/rules.d/00-vwtest.rules
  # Start again from nothing for the checks below.
  run 'uninstall after the pkexec run' 0 as_sudo "$disruptive" uninstall --confirm
  holds 'the membership the helper added' "$out" '"operator_membership":"removed"'
  ! id -nG vwtestop | grep -qw vwagents && pass 'the operator left vwagents' || fail "$(id vwtestop)"
}

# A home far deeper than PATH_MAX, the descriptor limit and any stack: an agent can make
# one by moving a chain into a new directory, so that is how it is made here. Only in CI's
# disposable container (ci-linux-deb.sh sets the variable on GitHub's runners alone): a
# storage driver may be unable to delete such a tree if the helper fails to.
helper_deep_tree() { # HOME
  if [[ ${VW_DISPOSABLE_CI:-} != 1 ]]; then
    echo 'skipped: the 20000-level home runs only in GitHub CI'
    return
  fi
  # shellcheck disable=SC2016 # the variables are perl's
  run 'a 20000-level home' 0 setpriv --reuid=vwagent-builder --regid=vwagent-builder --clear-groups \
    perl -e 'use strict;
      sub must { $_[0] or die "$_[1]: $! (errno ", $! + 0, ")\n" }
      must(chdir($ARGV[0]), "chdir");
      must(mkdir("deep"), "mkdir deep");
      for my $level (1 .. 20000) {
        must(mkdir("new"), "mkdir at level $level");
        must(rename("deep", "new/d"), "rename into level $level");
        must(rename("new", "deep"), "rename level $level");
      }' "$1"
}

# What cron, at and logind would start for ACCOUNT later. The files count, not the exit
# codes: at complains that no atd runs. There is no logind here, so its flag is written as
# it would write it.
helper_schedule() { # ACCOUNT
  local as=(setpriv --reuid="$1" --regid="$(id -g "$1")" --init-groups env -C / PATH="$PATH" HOME=/ USER="$1" LOGNAME="$1")
  out=$("${as[@]}" crontab - <<<'0 0 1 1 * true' 2>&1) || true
  [[ $(stat -c '%F %u' "/var/spool/cron/crontabs/$1" 2>/dev/null) == "regular file $(id -u "$1")" ]] &&
    pass "$1 has a crontab" || fail "no crontab of $1: $out"
  out=$("${as[@]}" at now + 7 days <<<'true' 2>&1) || true
  [[ -n $(helper_jobs "$(id -u "$1")") ]] && pass "$1 has an at job" || fail "no at job of $1: $out"
  install -d -m 0755 /var/lib/systemd/linger
  : >"/var/lib/systemd/linger/$1"
}

helper_jobs() { # UID
  find /var/spool/cron/atjobs -type f -uid "$1"
}

helper_not_scheduled() { # ACCOUNT UID
  [[ ! -e /var/spool/cron/crontabs/$1 && ! -e /var/lib/systemd/linger/$1 && -z $(helper_jobs "$2") ]] &&
    pass "nothing is scheduled for $1" ||
    fail "left for $1: $(ls /var/spool/cron/crontabs /var/lib/systemd/linger; helper_jobs "$2")"
}

helper_checks() {
  local agents=$1/vw-setup-helper-agents disruptive=$1/vw-setup-helper-disruptive
  local line path before program
  local anyone=(setpriv --reuid=65534 --regid=65534 --clear-groups)

  run 'status, unprivileged, nothing set up' 1 "${anyone[@]}" "$agents" status
  holds 'status' "$out" '"receipt":"absent"'
  run 'a mutating verb without root' 2 "${anyone[@]}" env SUDO_UID=65534 "$agents" agents.prepare
  holds 'refusal' "$err" 'denied'
  run 'no operator variable' 2 env -u SUDO_UID -u PKEXEC_UID "$agents" agents.prepare
  holds 'refusal' "$err" 'operator_mismatch'
  run 'root as the operator' 2 env SUDO_UID=0 "$agents" agents.prepare
  run 'both variables, different' 2 env SUDO_UID="$helper_uid" PKEXEC_UID=1 "$agents" agents.prepare
  cp "$agents" /tmp/vw-setup-helper-agents
  run 'a copy outside the package' 2 as_sudo /tmp/vw-setup-helper-agents agents.prepare
  rm /tmp/vw-setup-helper-agents
  run 'the wrong program file' 2 as_sudo "$disruptive" agents.prepare
  holds 'refusal' "$err" 'caller_refused'
  run 'create before prepare' 2 as_sudo "$agents" agent.create --name builder
  holds 'refusal' "$err" 'not_installed'
  [[ ! -e $helper_receipt ]] && pass 'refusals changed nothing' || fail 'a refusal left a receipt'

  # A strange umask must not matter.
  # shellcheck disable=SC2016
  run 'prepare' 0 env -i SUDO_UID="$helper_uid" bash -c 'umask 0; exec "$1" agents.prepare' _ "$agents"
  holds 'prepare' "$out" '"relogin_required":true'
  id -nG vwtestop | grep -qw vwagents && pass 'the operator is in vwagents' || fail "$(id vwtestop)"
  expect /run/vaultwarden-access directory root:root 755
  expect "/run/vaultwarden-access/$helper_uid" directory root:root 755
  expect "/run/vaultwarden-access/$helper_uid/agents" directory vwtestop:vwagents 750
  expect "$helper_receipt" 'regular file' root:root 644
  expect /run/vaultwarden-access-setup.lock 'regular empty file' root:root 600
  expect /etc/tmpfiles.d/vaultwarden-access-operator.conf 'regular file' root:root 644
  [[ ! -e /etc/sysusers.d/vaultwarden-access-operator.conf ]] && pass 'no sysusers line for the operator' ||
    fail 'the operator has a sysusers drop-in'

  run 'create (pkexec request)' 0 as_pkexec "$agents" agent.create '{"name":"builder"}'
  line=$(getent passwd vwagent-builder || true)
  if [[ $line =~ ^vwagent-builder:[^:]*:([0-9]+):([0-9]+):Vaultwarden\ Access\ agent\ builder:/var/lib/vaultwarden-access/agents/builder:/usr/sbin/nologin$ ]]; then
    pass "account $line"
    ((BASH_REMATCH[1] > 0 && BASH_REMATCH[1] < 1000)) && pass 'a system UID' || fail "UID ${BASH_REMATCH[1]}"
    holds 'create reports the UID' "$out" "\"uid\":${BASH_REMATCH[1]}"
  else
    fail "account '$line'"
  fi
  [[ $(id -nG vwagent-builder) == 'vwagent-builder vwagents' ]] && pass 'its groups' || fail "$(id vwagent-builder)"
  [[ $(getent shadow vwagent-builder | cut -d: -f2) == '!'* ]] && pass 'no password' || fail 'the account has a password'
  expect /var/lib/vaultwarden-access/agents/builder directory vwagent-builder:vwagent-builder 700
  expect /etc/sysusers.d directory root:root 755
  before=$(sha256sum /etc/passwd /etc/group "$helper_receipt" /etc/{sysusers,tmpfiles}.d/vaultwarden-access-*)
  run 'create again' 0 as_sudo "$agents" agent.create --name builder
  run 'prepare again' 0 as_pkexec "$agents" agents.prepare '{}'
  [[ $(sha256sum /etc/passwd /etc/group "$helper_receipt" /etc/{sysusers,tmpfiles}.d/vaultwarden-access-*) == "$before" ]] &&
    pass 'repeating changed no file' || fail 'repeating changed a file'
  run 'status, unprivileged, set up' 0 "${anyone[@]}" "$agents" status
  holds 'status' "$out" '"problems":[]'
  # An agent reaches the socket directory, others do not.
  setpriv --reuid=vwagent-builder --regid=vwagent-builder --init-groups ls "/run/vaultwarden-access/$helper_uid/agents" &&
    pass 'the agent reaches the socket directory' || fail 'the agent cannot reach the socket directory'
  ! "${anyone[@]}" ls "/run/vaultwarden-access/$helper_uid/agents" 2>/dev/null &&
    pass 'others do not' || fail 'anyone can list the socket directory'
  # What a boot does with the drop-ins: the same again, without a warning.
  helper_boot 'a boot accepts the drop-ins'
  [[ $(sha256sum /etc/passwd /etc/group "$helper_receipt" /etc/{sysusers,tmpfiles}.d/vaultwarden-access-*) == "$before" ]] &&
    pass 'a boot changed no file' || fail 'a boot changed a file'
  # A deleted account: no other agent may get its UID, and its record can be cleared. A
  # boot makes it again with the first free UID, here another one.
  run 'create a second agent' 0 as_sudo "$agents" agent.create --name second
  line=$(id -u vwagent-second)
  helper_schedule vwagent-second
  userdel vwagent-second
  # A fact about userdel, not about the helper.
  [[ -e /var/spool/cron/crontabs/vwagent-second ]] && echo 'note: userdel keeps the crontab' ||
    echo 'note: userdel removes the crontab'
  run 'create while a recorded account is gone' 2 as_sudo "$agents" agent.create --name third
  holds 'refusal' "$err" 'vwagent-second the helper created is gone'
  useradd --system --uid "$line" --no-create-home vwtestreuse
  helper_boot 'a boot makes the deleted account again'
  [[ $(id -u vwagent-second) != "$line" ]] && pass 'with another UID' || fail 'with the same UID'
  run 'uninstall, a recreated account' 0 as_sudo "$disruptive" uninstall --confirm
  holds 'the recreated account is not touched' "$out" 'sudo userdel vwagent-second and sudo rm -rf --one-file-system /var/lib/vaultwarden-access/agents/second'
  userdel vwagent-second
  rm -rf --one-file-system /var/lib/vaultwarden-access/agents/second
  run 'uninstall after the named steps' 0 as_sudo "$disruptive" uninstall --confirm
  holds 'its record is cleared' "$out" '"removed_accounts":["vwagent-second"]'
  [[ ! -e /var/spool/cron/crontabs/vwagent-second && ! -e /var/lib/systemd/linger/vwagent-second ]] &&
    pass 'its crontab and linger are gone' || fail 'its crontab or linger is left'
  [[ -n $(helper_jobs "$line") ]] && pass 'jobs of a UID that is another account now are kept' ||
    fail 'jobs of another account were removed'
  find /var/spool/cron/atjobs -type f -uid "$line" -delete
  id vwtestreuse >/dev/null && pass 'the account with its old UID is kept' || fail 'another account was removed'
  userdel vwtestreuse
  run 'prepare after uninstall' 0 as_sudo "$agents" agents.prepare
  run 'status after uninstall and prepare' 0 "$agents" status

  # Whether an agent may switch on linger for itself (§2 R7): a fact for the design.
  echo "note: set-self-linger: $(awk '/"org.freedesktop.login1.set-self-linger"/,/<\/defaults>/' \
    /usr/share/polkit-1/actions/org.freedesktop.login1.policy | grep -o '<allow_[^/]*' | tr '\n' ' ' || true)"

  # An account, a group, a home and a crontab that are not the helper's.
  useradd --system vwagent-taken
  groupadd --system vwagent-group
  mkdir /var/lib/vaultwarden-access/agents/home
  : >/var/spool/cron/crontabs/vwagent-cron
  before=$(sha256sum /etc/passwd /etc/group "$helper_receipt")
  for path in taken group home cron; do
    run "an existing $path" 2 as_pkexec "$agents" agent.create "{\"name\":\"$path\"}"
    [[ $out == '{"refusal":"exists"}' ]] && pass 'refused exists' || fail "refusal: $out"
  done
  [[ $(sha256sum /etc/passwd /etc/group "$helper_receipt") == "$before" ]] && pass 'none was adopted' || fail 'something changed'
  run 'disabling an account that is not its own' 2 as_sudo "$disruptive" agent.disable --name taken --acknowledge
  rmdir /var/lib/vaultwarden-access/agents/home
  rm /var/spool/cron/crontabs/vwagent-cron

  run 'disable without acknowledge' 2 as_pkexec "$disruptive" agent.disable '{"name":"builder"}'
  run 'disable' 0 as_pkexec "$disruptive" agent.disable '{"name":"builder","acknowledge":true}'
  [[ $(getent shadow vwagent-builder | cut -d: -f2,8) == '!'*:1 ]] && pass 'locked and expired' ||
    fail "shadow: $(getent shadow vwagent-builder)"
  run 'disable again' 0 as_sudo "$disruptive" agent.disable --name builder --acknowledge
  run 'create a disabled one' 2 as_sudo "$agents" agent.create --name builder
  run 'status with a disabled agent' 0 "$agents" status

  useradd vwtestother
  run 'another operator' 2 env SUDO_UID="$(id -u vwtestother)" "$agents" agents.prepare
  holds 'refusal' "$err" 'operator_mismatch'
  run 'another operator through pkexec' 2 env -u SUDO_UID PKEXEC_UID="$(id -u vwtestother)" \
    "$disruptive" agent.disable <<<'{"name":"builder","acknowledge":true}'
  holds 'refusal' "$err" 'operator_mismatch'
  run 'another administrator disables under sudo' 0 env SUDO_UID="$(id -u vwtestother)" \
    "$disruptive" agent.disable --name builder --acknowledge

  # Uninstall keeps the account, then removes it, with a hostile home and a live program.
  run 'uninstall without --confirm' 64 as_sudo "$disruptive" uninstall
  run 'uninstall' 0 as_sudo "$disruptive" uninstall --confirm
  compgen -G '/etc/*.d/vaultwarden-access-*' >/dev/null && fail 'a drop-in is left' || pass 'no drop-in is left'
  [[ ! -e /run/vaultwarden-access ]] && pass 'the socket directory is gone' || fail 'the socket directory is left'
  id vwagent-builder >/dev/null && [[ -d /var/lib/vaultwarden-access/agents/builder ]] &&
    pass 'account and home kept' || fail 'account or home removed'
  mkdir -p /root/vwtest-victim /var/lib/vaultwarden-access/agents/builder/a/b
  echo keep >/root/vwtest-victim/file
  ln -s /root/vwtest-victim /var/lib/vaultwarden-access/agents/builder/a/link
  ln -s / /var/lib/vaultwarden-access/agents/builder/root
  chown -hR vwagent-builder: /var/lib/vaultwarden-access/agents/builder/a /var/lib/vaultwarden-access/agents/builder/root
  helper_schedule vwagent-builder
  helper_schedule vwtestother
  line=$(id -u vwagent-builder)
  setpriv --reuid=vwagent-builder --regid=vwagent-builder --clear-groups sleep 600 &
  program=$!
  for _ in {1..100}; do
    pgrep -u vwagent-builder >/dev/null && break
    sleep 0.1
  done
  pgrep -u vwagent-builder >/dev/null && pass 'a program of the agent runs' || fail 'the test program did not start'
  run 'removal while its program runs' 3 as_sudo "$disruptive" uninstall --confirm --remove-agent-accounts
  holds 'the reason' "$out" "running program(s) (PID $program)"
  id vwagent-builder >/dev/null && [[ -d /var/lib/vaultwarden-access/agents/builder ]] &&
    pass 'both kept' || fail 'account or home removed'
  kill "$program"
  wait "$program" 2>/dev/null || true
  helper_deep_tree /var/lib/vaultwarden-access/agents/builder
  run 'uninstall with account removal' 0 as_sudo "$disruptive" uninstall --confirm --remove-agent-accounts
  ! id vwagent-builder >/dev/null 2>&1 && pass 'account removed' || fail 'the account is left'
  helper_not_scheduled vwagent-builder "$line"
  [[ -e /var/spool/cron/crontabs/vwtestother && -e /var/lib/systemd/linger/vwtestother && -n $(helper_jobs "$(id -u vwtestother)") ]] &&
    pass "another user's schedules are kept" || fail "another user's schedules were removed"
  ! getent group vwagent-builder >/dev/null && pass 'its group removed' || fail 'the group is left'
  [[ ! -e /var/lib/vaultwarden-access ]] && pass 'home, receipt and state removed' ||
    fail "left: $(find /var/lib/vaultwarden-access)"
  [[ $(cat /root/vwtest-victim/file) == keep ]] && pass 'links were not followed' || fail 'a link was followed'
  id vwagent-taken >/dev/null && pass 'a foreign vwagent- account is kept' || fail 'a foreign account was removed'
}

# What systemd does with the drop-ins at boot. Output and both exit codes count.
helper_boot() { # NAME
  local code=0
  out=$(systemd-sysusers 2>&1) || code=$?
  [[ $code == 0 && $out != *vaultwarden* ]] && pass "$1: sysusers" || fail "$1: systemd-sysusers exit $code: $out"
  code=0
  out=$(systemd-tmpfiles --create --prefix=/run/vaultwarden-access --prefix=/var/lib/vaultwarden-access 2>&1) || code=$?
  [[ $code == 0 && $out != *vwagent* && $out != *vaultwarden* ]] && pass "$1: tmpfiles" ||
    fail "$1: systemd-tmpfiles exit $code: $out"
}

# State for the upgrade and purge checks.
helper_leave_agent() {
  run 'prepare for the upgrade' 0 as_sudo "$1/vw-setup-helper-agents" agents.prepare
  run 'create for the upgrade' 0 as_sudo "$1/vw-setup-helper-agents" agent.create --name keeper
  helper_before=$(helper_state)
}

helper_state() {
  sha256sum "$helper_receipt" /etc/tmpfiles.d/vaultwarden-access-operator.conf \
    /etc/{sysusers,tmpfiles}.d/vaultwarden-access-agent-keeper.conf
  getent passwd vwagent-keeper
  stat -c '%n %U:%G %a' /var/lib/vaultwarden-access/agents/keeper
}

helper_after_upgrade() {
  [[ $(helper_state) == "$helper_before" ]] && pass 'the upgrade kept receipt, drop-ins, account and home' ||
    fail "after the upgrade: $(helper_state)"
  run 'the upgraded helper, existing agent' 0 as_sudo "$1/vw-setup-helper-agents" agent.create --name keeper
  run 'the upgraded helper, status' 0 "$1/vw-setup-helper-agents" status
}

helper_after_purge() {
  [[ $(helper_state) == "$helper_before" ]] && pass 'the purge kept receipt, drop-ins, account and home' ||
    fail "after the purge: $(helper_state)"
  # They still apply at the next boot, without the package's own sysusers file.
  helper_boot 'the drop-ins still apply without the package'
}

# Reinstalling brings the helper back, so what a purge left can still be removed.
helper_after_reinstall() {
  run 'the reinstalled helper, status' 0 "$1/vw-setup-helper-agents" status
  run 'the reinstalled helper removes everything' 0 as_sudo "$1/vw-setup-helper-disruptive" \
    uninstall --confirm --remove-agent-accounts
  ! id vwagent-keeper >/dev/null 2>&1 && [[ ! -e /var/lib/vaultwarden-access ]] &&
    pass 'nothing is left' || fail "left: $(getent passwd vwagent-keeper; find /var/lib/vaultwarden-access)"
}
