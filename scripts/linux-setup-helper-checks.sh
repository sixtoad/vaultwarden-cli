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

# Real pkexec, with a rule that answers for the password prompt: the action comes from
# the program's path and PKEXEC_UID is the caller. There is no login session in a
# container, so without the rule the policy must refuse.
helper_through_pkexec() {
  local agents=$1/vw-setup-helper-agents disruptive=$1/vw-setup-helper-disruptive code ready=no
  useradd --create-home vwtestop
  helper_uid=$(id -u vwtestop)
  local caller=(setpriv --reuid="$helper_uid" --regid="$(id -g vwtestop)" --init-groups)
  run 'pkexec without an active session' 127 "${caller[@]}" pkexec "$agents" agents.prepare <<<'{}'
  [[ ! -e $helper_receipt ]] && pass 'nothing changed' || fail 'a refused pkexec changed something'
  cat >/etc/polkit-1/rules.d/00-vwtest.rules <<'RULES'
polkit.addRule(function(action, subject) {
  if (action.id == "dev.vaultwarden.access.setup.agents" && subject.user == "vwtestop") return "yes";
});
RULES
  chmod 0644 /etc/polkit-1/rules.d/00-vwtest.rules
  for _ in {1..50}; do # polkitd notices new rules on its own
    code=0
    "${caller[@]}" pkexec "$agents" status </dev/null >/dev/null 2>&1 || code=$?
    [[ $code == 1 ]] && { ready=yes; break; }
    sleep 0.2
  done
  [[ $ready == yes ]] && pass 'polkitd took the test rule' || fail "polkitd never allowed the agents action ($code)"
  run 'pkexec agents.prepare' 0 "${caller[@]}" pkexec "$agents" agents.prepare <<<'{}'
  holds 'the operator is the pkexec caller' "$out" "\"name\":\"vwtestop\",\"uid\":$helper_uid"
  run 'the agents action does not cover the disruptive program' 127 \
    "${caller[@]}" pkexec "$disruptive" agent.disable <<<'{"name":"builder","acknowledge":true}'
  rm /etc/polkit-1/rules.d/00-vwtest.rules
  # Start again from nothing for the checks below.
  run 'uninstall after the pkexec run' 0 as_sudo "$disruptive" uninstall --confirm
  gpasswd -d vwtestop vwagents >/dev/null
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
  expect /etc/sysusers.d directory root:root 755
  expect "$helper_receipt" 'regular file' root:root 644
  expect /run/vaultwarden-access-setup.lock 'regular empty file' root:root 600
  for path in /etc/sysusers.d /etc/tmpfiles.d; do
    expect "$path/vaultwarden-access-operator.conf" 'regular file' root:root 644
  done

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
  out=$(systemd-sysusers 2>&1; systemd-tmpfiles --create --prefix=/run/vaultwarden-access --prefix=/var/lib/vaultwarden-access 2>&1) || true
  [[ $out != *vaultwarden* && $out != *vwagent* ]] && pass 'a boot accepts the drop-ins' || fail "boot: $out"

  # An account, a group and a home that are not the helper's.
  useradd --system vwagent-taken
  groupadd --system vwagent-group
  mkdir /var/lib/vaultwarden-access/agents/home
  before=$(sha256sum /etc/passwd /etc/group "$helper_receipt")
  for path in taken group home; do
    run "an existing $path" 2 as_pkexec "$agents" agent.create "{\"name\":\"$path\"}"
    [[ $out == '{"refusal":"exists"}' ]] && pass 'refused exists' || fail "refusal: $out"
  done
  [[ $(sha256sum /etc/passwd /etc/group "$helper_receipt") == "$before" ]] && pass 'none was adopted' || fail 'something changed'
  run 'disabling an account that is not its own' 2 as_sudo "$disruptive" agent.disable --name taken --acknowledge
  rmdir /var/lib/vaultwarden-access/agents/home

  run 'disable without acknowledge' 2 as_pkexec "$disruptive" agent.disable '{"name":"builder"}'
  run 'disable' 0 as_pkexec "$disruptive" agent.disable '{"name":"builder","acknowledge":true}'
  [[ $(getent shadow vwagent-builder | cut -d: -f2,8) == '!'*:1 ]] && pass 'locked and expired' ||
    fail "shadow: $(getent shadow vwagent-builder)"
  run 'disable again' 0 as_sudo "$disruptive" agent.disable --name builder --acknowledge
  run 'create a disabled one' 2 as_sudo "$agents" agent.create --name builder

  useradd vwtestother
  run 'another operator' 2 env SUDO_UID="$(id -u vwtestother)" "$agents" agents.prepare
  holds 'refusal' "$err" 'operator_mismatch'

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
  setpriv --reuid=vwagent-builder --regid=vwagent-builder --clear-groups sleep 600 &
  program=$!
  until pgrep -u vwagent-builder >/dev/null || ! kill -0 "$program" 2>/dev/null; do sleep 0.1; done
  run 'removal while its program runs' 3 as_sudo "$disruptive" uninstall --confirm --remove-agent-accounts
  id vwagent-builder >/dev/null && [[ -d /var/lib/vaultwarden-access/agents/builder ]] &&
    pass 'both kept' || fail 'account or home removed'
  kill "$program"
  wait "$program" 2>/dev/null || true
  run 'uninstall with account removal' 0 as_sudo "$disruptive" uninstall --confirm --remove-agent-accounts
  ! id vwagent-builder >/dev/null 2>&1 && pass 'account removed' || fail 'the account is left'
  ! getent group vwagent-builder >/dev/null && pass 'its group removed' || fail 'the group is left'
  [[ ! -e /var/lib/vaultwarden-access ]] && pass 'home, receipt and state removed' ||
    fail "left: $(find /var/lib/vaultwarden-access)"
  [[ $(cat /root/vwtest-victim/file) == keep ]] && pass 'links were not followed' || fail 'a link was followed'
  id vwagent-taken >/dev/null && pass 'a foreign vwagent- account is kept' || fail 'a foreign account was removed'
}

# State for the upgrade and purge checks.
helper_leave_agent() {
  run 'prepare for the upgrade' 0 as_sudo "$1/vw-setup-helper-agents" agents.prepare
  run 'create for the upgrade' 0 as_sudo "$1/vw-setup-helper-agents" agent.create --name keeper
  helper_before=$(helper_state)
}

helper_state() {
  sha256sum "$helper_receipt" /etc/{sysusers,tmpfiles}.d/vaultwarden-access-{operator,agent-keeper}.conf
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
  systemd-sysusers && systemd-tmpfiles --create --prefix=/run/vaultwarden-access --prefix=/var/lib/vaultwarden-access &&
    pass 'the drop-ins still apply without the package' || fail 'the drop-ins need the package'
}
