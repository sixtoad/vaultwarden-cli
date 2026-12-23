//! `vaultwarden-accessd --companion-pair` as a process: its console, exit codes
//! and signals. The protocol itself is tested in `adapters::companion_pair`, and
//! against the companion's own half in `companion/rust/tests/pairing_provider.rs`.
#![cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

struct State {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn accessd(root: &Path) -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("vaultwarden-accessd"));
    command
        .args(["--state-root", root.to_str().unwrap()])
        .env_remove("VAULTWARDEN_ACCESS_STATE_ROOT")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn state() -> State {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap().join("state");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, PermissionsExt::from_mode(0o700)).unwrap();
    let setup = accessd(&root)
        .args(["--setup-provider-tls", "--tls-server-ip", "127.0.0.1"])
        .output()
        .unwrap();
    assert!(setup.status.success(), "{setup:?}");
    State { _dir: dir, root }
}

impl State {
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(&self.root)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                (name, std::fs::read(path).unwrap())
            })
            .collect()
    }

    /// Started, with its invitation line read.
    fn pair(&self) -> (Child, BufReader<ChildStdout>, serde_json::Value) {
        // Another process can take the free port first: then try the next one.
        (0..10)
            .find_map(|_| self.pair_on_a_free_port())
            .expect("a free port")
    }

    fn pair_on_a_free_port(&self) -> Option<(Child, BufReader<ChildStdout>, serde_json::Value)> {
        // The mode itself refuses to choose one.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = accessd(&self.root)
            .args(["--companion-pair", "--companion-label", "Mac"])
            .args(["--companion-listen", &format!("127.0.0.1:{port}")])
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        if out.read_line(&mut line).unwrap() == 0 {
            let (_, stderr, _) = end(child, out);
            assert!(stderr.contains("cannot listen"), "{stderr}");
            return None;
        }
        let invitation: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(invitation["event"], "invitation");
        assert_eq!(invitation["endpoint"], format!("127.0.0.1:{port}"));
        assert_eq!(invitation["expires_in_seconds"], 570);
        Some((child, out, invitation))
    }
}

/// The rest of stdout, all of stderr, and the exit code (`None`: killed).
fn end(mut child: Child, mut out: impl Read) -> (String, String, Option<i32>) {
    let (mut stdout, mut stderr) = (String::new(), String::new());
    out.read_to_string(&mut stdout).unwrap();
    let mut errors = child.stderr.take().unwrap();
    errors.read_to_string(&mut stderr).unwrap();
    (stdout, stderr, child.wait().unwrap().code())
}

const CANCELLED: &str =
    "{\"version\":1,\"event\":\"finished\",\"outcome\":\"not_paired\",\"reason\":\"cancelled\"}\n";

#[test]
fn a_signal_or_a_closed_console_ends_it_with_the_state_as_before() {
    let state = state();
    let before = state.files();
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, 0] {
        let (mut child, out, invitation) = state.pair();
        if signal == 0 {
            drop(child.stdin.take());
        } else {
            let pid = libc::pid_t::try_from(child.id()).unwrap();
            // SAFETY: signals the child this test started and has not waited for.
            assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
        }
        let (stdout, stderr, code) = end(child, out);
        assert_eq!((stdout.as_str(), code), (CANCELLED, Some(7)), "{signal}");
        // Standard input is a pipe here: nothing for a person, no secret.
        assert_eq!(stderr, "", "{invitation}");
        assert_eq!(state.files(), before);
    }
}

#[test]
fn a_kill_leaves_the_state_as_before_and_pairing_can_start_again() {
    let state = state();
    let before = state.files();
    for _ in 0..2 {
        let (mut child, out, _invitation) = state.pair();
        child.kill().unwrap();
        assert_eq!(end(child, out).2, None);
        assert_eq!(state.files(), before);
    }
}

#[test]
fn a_line_nobody_asked_for_is_not_compared_or_repeated() {
    let state = state();
    let (mut child, mut out, _invitation) = state.pair();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"1234-5678\n")
        .unwrap();
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line, "{\"version\":1,\"event\":\"code_not_expected\"}\n");
    drop(child.stdin.take());
    assert_eq!(end(child, out), (CANCELLED.into(), String::new(), Some(7)));
}

#[test]
fn a_second_mode_beside_a_running_one_is_refused() {
    let state = state();
    let before = state.files();
    let (mut child, out, _invitation) = state.pair();
    let second = accessd(&state.root)
        .args(["--companion-pair", "--companion-label", "Other"])
        .args(["--companion-listen", "127.0.0.1:9"])
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(4), "{second:?}");
    assert!(second.stdout.is_empty());
    drop(child.stdin.take());
    assert_eq!(end(child, out).2, Some(7));
    assert_eq!(state.files(), before);
}

#[test]
fn it_needs_a_port() {
    let state = state();
    let output = accessd(&state.root)
        .args(["--companion-pair", "--companion-label", "Mac"])
        .args(["--companion-listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}
