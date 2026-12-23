//! `vw-setup-helper`: the Linux root setup helper (docs/design/linux-setup-helper.md §6).
//!
//! One binary, installed as two files because pkexec picks the polkit action by the
//! program's path: `vw-setup-helper-agents` and `vw-setup-helper-disruptive`. It
//! manages the operator's membership in `vwagents`, the agent socket directory and
//! the restricted agent accounts, and nothing else: it never reads provider state or
//! secrets and never runs provider code.

// Elsewhere only the tests use the core.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(unix)]
mod accounts;
#[cfg(unix)]
mod cli;
#[cfg(unix)]
mod dropins;
#[cfg(unix)]
mod files;
#[cfg(unix)]
mod host;
#[cfg(unix)]
mod layout;
#[cfg(unix)]
mod limits;
#[cfg(unix)]
mod names;
#[cfg(unix)]
mod operator;
#[cfg(unix)]
mod receipt;
#[cfg(unix)]
mod refusal;
#[cfg(unix)]
mod remove_tree;
#[cfg(unix)]
mod request;
#[cfg(unix)]
mod schedules;
#[cfg(all(test, unix))]
mod tests;
#[cfg(unix)]
mod tools;
#[cfg(unix)]
mod verb;
#[cfg(unix)]
mod verbs;

/// The release this helper was built for.
#[cfg(unix)]
const VERSION: &str = env!("VW_RELEASE_VERSION");

/// Read by scripts/package-linux-deb.py, which refuses a helper of another release.
#[cfg(unix)]
#[used]
static RELEASE_MARKER: &str = concat!("vw-setup-helper-release=", env!("VW_RELEASE_VERSION"), ";");

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    // `#[used]` alone does not stop every linker from dropping the marker.
    std::hint::black_box(RELEASE_MARKER);
    limits::reset();
    limits::reset_child_signal();
    cli::main()
}

/// Other systems build the crate for its tests; the program itself refuses there.
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("vw-setup-helper: only Linux is supported");
    std::process::ExitCode::from(64)
}
