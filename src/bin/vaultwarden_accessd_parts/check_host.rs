//! `vaultwarden-accessd --check-host` (docs/design/linux-setup-helper.md §4.6):
//! handled before the provider's argument parser, which requires a state root
//! this read-only mode neither needs nor touches.
use std::ffi::OsString;
use std::process::ExitCode;

/// `Some(exit code)` when the arguments are exactly `--check-host`; the report
/// is one JSON line on stdout. Anything else, including `--check-host` beside
/// another argument, after `--` or as another option's value, is left to the
/// argument parser, where `--check-host` is `exclusive` (a usage error, exit 2,
/// nothing checked) and never reaches this report.
pub(super) fn run_if_requested(args: impl Iterator<Item = OsString>) -> Option<ExitCode> {
    let args: Vec<OsString> = args.collect();
    if args != ["--check-host"] {
        return None;
    }
    let report = vaultwarden_cli::adapters::host_check::run();
    println!("{}", report.json());
    Some(ExitCode::from(report.exit_code()))
}
