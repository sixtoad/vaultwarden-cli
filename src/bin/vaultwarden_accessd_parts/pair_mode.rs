//! `--companion-pair`: the console around `adapters::companion_pair`
//! (docs/design/linux-setup-helper.md §15.4). JSON lines on stdout; the code is
//! one line on stdin, typed by the owner or written by the wizard. Hints for a
//! person go to stderr, only when stdin is a terminal. Closing stdin or a
//! SIGINT, SIGTERM or SIGHUP cancels.
use super::Args;
use std::io::{IsTerminal, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use vaultwarden_cli::adapters::companion_pair::{
    Limits, Outcome, PairEvent, PairRequest, console, pair,
};
use vaultwarden_cli::adapters::provider_setup::SYSTEM_OPENSSL;

/// The mode ran and ended with nothing enrolled; the last line names why.
const NOT_PAIRED: u8 = 7;

pub(super) fn run(args: &Args) -> ExitCode {
    let (Some(listen), Some(label)) = (args.companion_listen, args.companion_label.clone()) else {
        return ExitCode::from(2);
    };
    if listen.port() == 0 {
        eprintln!("vaultwarden-accessd: --companion-listen needs a port");
        return ExitCode::from(2);
    }
    let stop = Arc::new(AtomicBool::new(false));
    // Dropped last: it owns the signal handlers.
    let Some(_signals) = stop_on_signals(&stop) else {
        eprintln!("vaultwarden-accessd: cannot install the signal handlers");
        return ExitCode::FAILURE;
    };
    let (sender, input) = std::sync::mpsc::channel();
    // Never joined: it may block on the console until the process ends.
    std::thread::spawn(move || console::read_lines(std::io::stdin().lock(), &sender));
    let request = PairRequest {
        state_root: args.state_root.clone(),
        openssl: SYSTEM_OPENSSL.into(),
        listen,
        host: args.companion_host.clone(),
        label,
    };
    let terminal = std::io::stdin().is_terminal();
    let result = pair(&request, Limits::default(), &input, &stop, &mut |event| {
        let shown = print_line(event);
        if terminal && let Some(hint) = hint(event) {
            eprintln!("{hint}");
        }
        shown
    });
    match result {
        Ok(Outcome::Paired { .. }) => ExitCode::SUCCESS,
        Ok(Outcome::NotPaired { .. }) => ExitCode::from(NOT_PAIRED),
        Err(error) => {
            eprintln!("vaultwarden-accessd: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

fn print_line(event: &PairEvent<'_>) -> bool {
    let mut line = event.line();
    line.push('\n');
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes())
        .and_then(|()| out.flush())
        .is_ok()
}

fn hint(event: &PairEvent<'_>) -> Option<&'static str> {
    match event {
        PairEvent::Invitation { .. } => Some(
            "Paste the invitation (vwp1.…) into the companion on the other computer. \
             It is valid for a few minutes, for one device.",
        ),
        PairEvent::CodeNeeded => {
            Some("Type the 8-digit code that the other computer shows, then press Enter:")
        }
        PairEvent::CodeInvalid { .. } => Some("That is not an 8-digit code. Type it again:"),
        PairEvent::CodeNotExpected => {
            Some("No companion has joined yet. Type the code when you are asked for it.")
        }
        PairEvent::Enrolled { .. } | PairEvent::Finished(_) => None,
    }
}

fn stop_on_signals(stop: &Arc<AtomicBool>) -> Option<tokio::runtime::Runtime> {
    use tokio::signal::unix::{SignalKind, signal};
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .ok()?;
    let _entered = runtime.enter();
    for kind in [
        SignalKind::interrupt(),
        SignalKind::terminate(),
        SignalKind::hangup(),
    ] {
        let mut signals = signal(kind).ok()?;
        let stop = stop.clone();
        runtime.spawn(async move {
            signals.recv().await;
            stop.store(true, Ordering::Release);
        });
    }
    drop(_entered);
    Some(runtime)
}
