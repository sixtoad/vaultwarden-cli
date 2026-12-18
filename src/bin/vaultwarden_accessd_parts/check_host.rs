//! `vaultwarden-accessd --check-host` (docs/design/linux-setup-helper.md §4.6):
//! handled before the provider's argument parser, which requires a state root
//! this read-only mode neither needs nor touches.
use std::ffi::OsString;
use std::process::ExitCode;

/// `Some(exit code)` when the arguments ask for `--check-host`. It must be the
/// only argument (exit 2 otherwise, nothing is checked); the report is one JSON
/// line on stdout.
pub(super) fn run_if_requested(args: impl Iterator<Item = OsString>) -> Option<ExitCode> {
    let args: Vec<OsString> = args.collect();
    if !args.iter().any(|arg| arg == "--check-host") {
        return None;
    }
    if args.len() != 1 {
        eprintln!("vaultwarden-accessd: --check-host takes no other argument");
        return Some(ExitCode::from(2));
    }
    let report = vaultwarden_cli::adapters::host_check::run();
    println!("{}", report.json());
    Some(ExitCode::from(report.exit_code()))
}
