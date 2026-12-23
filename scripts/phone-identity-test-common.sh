# shellcheck shell=bash
# Shared by phone-identity-test-android.sh and phone-identity-test-ios.sh
# (sourced, bash 3.2). Starts the throwaway provider of the phone identity
# device test, src/adapters/companion/phone_identity_device.rs, and follows
# its phases. All of its state is in a private temporary directory that
# with-secure-test-tmpdir.sh removes when the script ends.
# See docs/mobile-clients.md, "Phone identity device test".

: "${repo:?set by the calling script}"
PROVIDER_PORT=18443
HELPER_PORT=18444
server_pid=
tail_pid=
results=
control=
commit=$(git -C "$repo" rev-parse HEAD)
outcome='NOT FINISHED'

die() { echo "error: $*" >&2; exit 1; }

refuse_automation() {
  if [ -n "${CI:-}${GITHUB_ACTIONS:-}" ]; then
    echo 'refusing: this test is run by a person with a phone, never in CI' >&2; exit 2
  fi
  [ -t 0 ] && [ -t 1 ] || { echo 'refusing: run it in a terminal' >&2; exit 2; }
}

# Re-runs the calling script inside a private directory. Builds keep the
# usual TMPDIR and permissions; only the server's state goes to the private
# one, and the server and the results file use umask 077.
enter_private_directory() {
  if [ -z "${VW_IDENTITY_TEST_PRIVATE:-}" ]; then
    export VW_IDENTITY_TEST_PRIVATE=1 VW_IDENTITY_TEST_USUAL_TMPDIR="${TMPDIR:-/tmp}"
    exec bash "$repo/scripts/with-secure-test-tmpdir.sh" bash "$0" "$@"
  fi
  private=$TMPDIR
  export TMPDIR="$VW_IDENTITY_TEST_USUAL_TMPDIR"
  umask 022
  unset VW_IDENTITY_TEST_PRIVATE VW_IDENTITY_TEST_USUAL_TMPDIR
  control="$private/control"
  mkdir -m 700 "$control"
}

need() { command -v "$1" >/dev/null 2>&1 || die "$1 is not installed. $2"; }

record() { printf '%s\n' "$*" >> "$results"; }

start_results() { # <platform> <directory>
  mkdir -p "$2"
  results="$(cd "$2" && pwd)/phone-identity-$1-$(date -u +%Y%m%dT%H%M%SZ).txt"
  (umask 077 && : > "$results")
  record "# Phone identity device test: $1"
  record "recorded_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  record "checkout_commit: $commit"
  record "checkout_changed: $([ -z "$(git -C "$repo" status --porcelain)" ] && echo no || echo yes)"
}

finish() { # the EXIT trap of both scripts
  status=$?
  trap - EXIT
  # The last attempt failed and none passed after it: that is the answer.
  if [ "$outcome" = 'NOT FINISHED' ] && [ -n "$control" ] && [ -f "$control/failed" ]; then
    outcome="FAILED in phase $(failed_phase)"
    status=1
  fi
  if type platform_cleanup >/dev/null 2>&1; then platform_cleanup || true; fi
  if [ -n "$server_pid" ]; then
    : > "$control/stop" 2>/dev/null || true
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  sleep 1 # let the last result lines reach the screen
  [ -z "$tail_pid" ] || { kill "$tail_pid" 2>/dev/null || true; wait "$tail_pid" 2>/dev/null || true; }
  if [ -n "$results" ]; then
    record "result: $outcome"
    echo; echo "Result: $outcome"; echo "Results file: $results"
  fi
  if [ "$status" -eq 0 ] && [ "$outcome" != PASSED ]; then status=1; fi
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

build_server() {
  need cargo 'Install Rust (rustup.rs).'
  need python3 'Install the Xcode command line tools.'
  [ -x /usr/bin/openssl ] || die '/usr/bin/openssl is missing.'
  echo 'Building the test server (the first time takes some minutes)...'
  (cd "$repo" && cargo test -j 2 --locked --lib --no-run --message-format=json) > "$private/build.json" \
    || die 'The test server did not build.'
  server_binary=$(python3 - "$private/build.json" <<'PY'
import json, sys
found = ""
for line in open(sys.argv[1]):
    try: item = json.loads(line)
    except ValueError: continue
    if item.get("reason") == "compiler-artifact" and item.get("executable") \
            and item["profile"]["test"] and item["target"]["name"] == "vaultwarden_cli":
        found = item["executable"]
print(found)
PY
)
  [ -x "$server_binary" ] || die 'The test server binary was not found.'
}

start_server() { # <platform> <address> <token>
  (
    cd "$repo" || exit 1
    umask 077
    VW_IDENTITY_TEST_PLATFORM=$1 VW_IDENTITY_TEST_ADDRESS=$2 VW_IDENTITY_TEST_TOKEN=$3
    VW_IDENTITY_TEST_PROVIDER_PORT=$PROVIDER_PORT VW_IDENTITY_TEST_HELPER_PORT=$HELPER_PORT
    VW_IDENTITY_TEST_CONTROL=$control VW_IDENTITY_TEST_RESULTS=$results TMPDIR=$private
    VW_IDENTITY_TEST_COMMIT=$commit
    export VW_IDENTITY_TEST_PLATFORM VW_IDENTITY_TEST_ADDRESS VW_IDENTITY_TEST_TOKEN TMPDIR
    export VW_IDENTITY_TEST_COMMIT VW_IDENTITY_TEST_PROVIDER_PORT VW_IDENTITY_TEST_HELPER_PORT VW_IDENTITY_TEST_CONTROL VW_IDENTITY_TEST_RESULTS
    exec "$server_binary" --exact --ignored --nocapture \
      adapters::companion::phone_identity_device::phone_identity_device_server
  ) > "$private/server.log" 2>&1 &
  server_pid=$!
  tail -n 0 -f "$results" &
  tail_pid=$!
  local waited=0
  while [ ! -f "$control/phase" ]; do
    kill -0 "$server_pid" 2>/dev/null \
      || { sleep 1; die "The test server did not start (see the line above). Is another test running on ports $PROVIDER_PORT and $HELPER_PORT?"; }
    waited=$((waited + 1))
    [ "$waited" -lt 60 ] || die 'The test server did not start in 60 seconds.'
    sleep 1
  done
}

phase_number() {
  case "$1" in
    identity) echo 1 ;; relaunch) echo 2 ;; reinstall) echo 3 ;; cleanup) echo 4 ;; done) echo 5 ;; *) echo 0 ;;
  esac
}
server_phase() { phase_number "$(cat "$control/phase" 2>/dev/null || true)"; }
# The server writes "<attempts> <phase>" to this file, and removes it when the
# phase passes.
failed_attempts() { cut -d' ' -f1 "$control/failed" 2>/dev/null || true; }
failed_phase() { cut -d' ' -f2 "$control/failed" 2>/dev/null || true; }

shown_attempts=
hint_shown=
# Waits until the server reached <phase>. A failed attempt keeps the phase, so
# the owner can tap Run again. The calling script defines keep_failure_hint
# and unreachable_hint.
wait_for_phase() {
  local wanted waited=0 attempts
  wanted=$(phase_number "$1")
  # The server's hour starts here, not before the iPhone build.
  : > "$control/waiting"
  while [ "$(server_phase)" -lt "$wanted" ]; do
    if [ -f "$control/wrong_commit" ]; then
      outcome='FAILED: the app is from another commit'
      sleep 1
      die "The app was built from commit $(cat "$control/wrong_commit"), but this checkout is at $commit.
Check out the app's commit, or use the app built from this one."
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
      # It ends by itself right after the last phase.
      [ "$(server_phase)" -ge "$wanted" ] || die 'The test server stopped. It ends after one hour of waiting for the phone.'
    fi
    attempts=$(failed_attempts)
    if [ -n "$attempts" ] && [ "$attempts" != "$shown_attempts" ]; then
      shown_attempts=$attempts
      sleep 1 # after the attempt's own lines
      echo; echo ">>> This attempt FAILED in phase $(failed_phase). The FAIL lines above say where."
      echo '    To try again: tap Run on the phone.'
      echo '    To keep this as the answer: press Ctrl-C here. The results then say FAILED.'
      keep_failure_hint
    fi
    if [ -z "$hint_shown" ] && [ "$waited" -ge 60 ] && [ ! -f "$control/contact" ]; then
      hint_shown=1
      echo; echo '>>> The app has not reached this computer yet. If you tapped Run and it says server_unreachable:'
      unreachable_hint
    fi
    waited=$((waited + 1))
    sleep 1
  done
}
