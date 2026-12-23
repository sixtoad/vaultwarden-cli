//! The command line. Through pkexec argv is only the verb and the request is JSON on
//! stdin; under sudo the request is flags. stdout carries one JSON line, stderr the
//! explanation of a refusal.

use crate::layout::{INSTALL_DIR, Layout};
use crate::operator::{self, Mode, Operator};
use crate::refusal::{Error, Refusal, Result};
use crate::request::Request;
use crate::verb::{Action, Verb};
use crate::verbs;
use serde_json::json;
use std::io::{Read, Write};
use std::path::PathBuf;

/// The macOS helper's exit codes (§M.3.8, and 3 from its `uninstall`).
pub const DONE: u8 = 0;
pub const UNHEALTHY: u8 = 1;
pub const REFUSED: u8 = 2;
pub const INCOMPLETE: u8 = 3;
pub const USAGE: u8 = 64;

const HELP: &str = "\
Usage: vw-setup-helper-agents     status
       sudo vw-setup-helper-agents     agents.prepare
       sudo vw-setup-helper-agents     agent.create --name NAME
       sudo vw-setup-helper-disruptive agent.disable --name NAME --acknowledge
       sudo vw-setup-helper-disruptive uninstall --confirm [--remove-agent-accounts]
Through pkexec, pass only the verb and one JSON object on standard input.";

/// What the process was started with.
pub struct Process<'a> {
    pub arguments: Vec<String>,
    pub real_uid: u32,
    pub effective_uid: u32,
    pub pkexec_uid: Option<String>,
    pub sudo_uid: Option<String>,
    pub executable: PathBuf,
    pub stdin: &'a mut dyn Read,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
}

#[cfg(target_os = "linux")]
pub fn main() -> std::process::ExitCode {
    // Undecodable bytes become U+FFFD, which no verb, flag or UID contains.
    let variable = |name| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
    // SAFETY: both calls always succeed and touch no memory.
    let (real_uid, effective_uid) = unsafe { (libc::getuid(), libc::geteuid()) };
    let process = Process {
        arguments: std::env::args_os()
            .skip(1)
            .map(|value| value.to_string_lossy().into_owned())
            .collect(),
        real_uid,
        effective_uid,
        pkexec_uid: variable("PKEXEC_UID"),
        sudo_uid: variable("SUDO_UID"),
        // /proc/self/exe; empty (refused) if it cannot be read.
        executable: std::env::current_exe().unwrap_or_default(),
        stdin: &mut std::io::stdin().lock(),
        stdout: &mut std::io::stdout().lock(),
        stderr: &mut std::io::stderr().lock(),
    };
    run(&Layout::production(), process).into()
}

pub fn run(layout: &Layout, process: Process<'_>) -> u8 {
    let Some(verb) = process.arguments.first().and_then(|text| Verb::parse(text)) else {
        return say(process.stderr, HELP, USAGE);
    };
    let flags = &process.arguments[1..];
    if verb == Verb::Status {
        if !flags.is_empty() {
            return say(process.stderr, HELP, USAGE);
        }
        let caller = match process.real_uid {
            0 => operator::caller(process.pkexec_uid.as_deref(), process.sudo_uid.as_deref())
                .ok()
                .map(|(_, uid)| uid),
            uid => Some(uid),
        };
        let status = verbs::status(layout, caller);
        let code = if status.healthy { DONE } else { UNHEALTHY };
        return say(process.stdout, &status.report.to_string(), code);
    }
    let pkexec = process.pkexec_uid.is_some();
    let request = if pkexec {
        if !flags.is_empty() {
            return say(process.stderr, HELP, USAGE);
        }
        None
    } else {
        match Request::from_flags(verb, flags) {
            Ok(request) => Some(request),
            Err(usage) => {
                return say(
                    process.stderr,
                    &format!("vw-setup-helper: {usage}\n{HELP}"),
                    USAGE,
                );
            }
        }
    };
    let Process {
        stdin,
        stdout,
        stderr,
        ..
    } = process;
    let identity = Identity {
        real_uid: process.real_uid,
        effective_uid: process.effective_uid,
        pkexec_uid: process.pkexec_uid.as_deref(),
        sudo_uid: process.sudo_uid.as_deref(),
        executable: &process.executable,
    };
    match mutate(layout, verb, &identity, request, stdin) {
        Ok(outcome) => {
            let code = if outcome.complete { DONE } else { INCOMPLETE };
            say(stdout, &outcome.result.to_string(), code)
        }
        Err(Error { refusal, message }) => {
            let name = refusal.name();
            if pkexec {
                say(stdout, &json!({ "refusal": name }).to_string(), REFUSED);
            }
            say(
                stderr,
                &format!("vw-setup-helper: {name}: {message}"),
                REFUSED,
            )
        }
    }
}

struct Identity<'a> {
    real_uid: u32,
    effective_uid: u32,
    pkexec_uid: Option<&'a str>,
    sudo_uid: Option<&'a str>,
    executable: &'a std::path::Path,
}

fn mutate(
    layout: &Layout,
    verb: Verb,
    identity: &Identity<'_>,
    request: Option<Request>,
    stdin: &mut dyn Read,
) -> Result<verbs::Outcome> {
    if identity.real_uid != 0 || identity.effective_uid != 0 {
        return Err(Refusal::Denied.because(format!("{} must run as root", verb.name())));
    }
    let program = Action::of_program(identity.executable, &layout.at(INSTALL_DIR))?;
    if verb.action() != Some(program) {
        return Err(Refusal::CallerRefused.because(format!(
            "{} is not a verb of {}",
            verb.name(),
            program.program()
        )));
    }
    // Root without PKEXEC_UID is an administrator already; the operator may be gone.
    if let (None, true, Some(request)) = (identity.pkexec_uid, verb.any_administrator(), &request) {
        return verbs::run(layout, None, request);
    }
    let (mode, uid) = operator::caller(identity.pkexec_uid, identity.sudo_uid)?;
    let request = match (mode, request) {
        (Mode::Sudo, Some(request)) => request,
        _ => Request::from_json(verb, stdin)?,
    };
    let operator = Operator::resolve(layout, uid)?;
    verbs::run(layout, Some(&operator), &request)
}

/// A closed output must not turn a finished change into a panic.
fn say(output: &mut dyn Write, text: &str, code: u8) -> u8 {
    drop(writeln!(output, "{text}").and_then(|()| output.flush()));
    code
}
