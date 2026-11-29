# Sourced by the two GUI build steps. The guest identity is checked before setup.
if [[ ${RUNNER_OS:-} == macOS && ${RUNNER_ENVIRONMENT:-} == self-hosted ]]; then
  python3 scripts/disposable_macos_ci.py || return 1
  # Match Flutter's prebuilt framework symlinks during build and extraction.
  umask 022
  # Hold the guest display awake while this build shell exists. The
  # assertion alone does not stop the guest's 20-minute idle screen lock, so
  # post a real input event every four minutes too (#99).
  build_pid=$$
  nudge_python=$(command -v python3)
  nudge_script=$PWD/.github/ci/nudge-guest-input.py
  (
    while kill -0 "$build_pid" 2>/dev/null; do
      "$nudge_python" "$nudge_script" || :
      /usr/bin/caffeinate -diu -w "$build_pid" -t 240 || exit 1
    done
  ) </dev/null >/dev/null 2>&1 &
fi
