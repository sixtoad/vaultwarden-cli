//! Child processes: one of the fixed absolute tools, an empty environment, no shell, no
//! input, bounded output and a deadline.

use crate::layout::{Layout, Tool};
use crate::refusal::{Refusal, Result, io};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(60);
const MAX_OUTPUT: usize = 64 * 1024;

pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Run a tool to its end; a timeout is `internal`, an exit code is the caller's.
pub fn run(layout: &Layout, tool: Tool, arguments: &[&str]) -> Result<Output> {
    run_within(layout, tool, arguments, DEADLINE)
}

pub fn run_within(
    layout: &Layout,
    tool: Tool,
    arguments: &[&str],
    deadline: Duration,
) -> Result<Output> {
    let end = Instant::now() + deadline;
    let mut child = Command::new(layout.at(tool.path()))
        .args(arguments)
        .env_clear()
        .current_dir(layout.root())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(io(format!("run {}", tool.path())))?;
    let stdout = collect(child.stdout.take());
    let stderr = collect(child.stderr.take());
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => break None,
            Err(error) => {
                kill_group(&child);
                return Err(io(format!("wait for {}", tool.path()))(error));
            }
        }
    };
    let Some(status) = status else {
        kill_group(&child);
        child.wait().map_err(io(format!("end {}", tool.path())))?;
        return Err(Refusal::Internal.because(format!(
            "{} did not finish within {} s",
            tool.path(),
            deadline.as_secs()
        )));
    };
    Ok(Output {
        code: status.code(),
        stdout: text(&stdout),
        stderr: text(&stderr),
    })
}

/// Run a tool that must succeed.
pub fn must(layout: &Layout, tool: Tool, arguments: &[&str]) -> Result<()> {
    let output = run(layout, tool, arguments)?;
    if output.code == Some(0) {
        return Ok(());
    }
    Err(Refusal::Internal.because(format!(
        "{} {} failed ({}): {}",
        tool.path(),
        arguments.join(" "),
        exit(&output),
        output.stderr.trim()
    )))
}

pub fn exit(output: &Output) -> String {
    output.code.map_or_else(
        || "killed by a signal".to_owned(),
        |code| format!("exit {code}"),
    )
}

/// Only for a child that has not been waited for, so its group id cannot be reused.
fn kill_group(child: &Child) {
    if let Ok(group) = i32::try_from(child.id()) {
        // SAFETY: plain system call; the group was made for this child.
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
    }
}

/// Read to the end on a thread, keeping the first `MAX_OUTPUT` bytes.
fn collect(stream: Option<impl Read + Send + 'static>) -> Receiver<Vec<u8>> {
    let (sender, receiver) = channel();
    if let Some(mut stream) = stream {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut buffer = [0_u8; 8192];
            while let Ok(count @ 1..) = stream.read(&mut buffer) {
                let room = MAX_OUTPUT.saturating_sub(kept.len()).min(count);
                kept.extend_from_slice(&buffer[..room]);
            }
            // The receiver is gone only when the caller already gave up.
            drop(sender.send(kept));
        });
    }
    receiver
}

/// A process the tool left behind may keep the pipe open; do not wait for it long.
fn text(stream: &Receiver<Vec<u8>>) -> String {
    let bytes = stream
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}
