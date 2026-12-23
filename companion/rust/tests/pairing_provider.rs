//! The joining half against the real provider: the whole pairing, and what a
//! signal or a kill at each stage leaves behind. It needs the provider binary
//! (`cargo build --bin vaultwarden-accessd` in the repository root):
//!
//! `VW_PAIRING_PROVIDER=/abs/vaultwarden-accessd cargo test --test pairing_provider -- --ignored`
//!
//! under `scripts/with-secure-test-tmpdir.sh`, as the provider's own tests.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use companion_core::api::pairing as bridge;
use companion_core::pairing::client::PairingClient;
use companion_core::pairing::joiner::{EndReason, Progress};
use companion_core::pairing::PairingError;
use companion_core::setup::csr::{assemble, request_info};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

/// Far more than anything here needs, on any machine.
const PATIENCE: Duration = Duration::from_secs(120);

struct Provider {
    _dir: tempfile::TempDir,
    state: PathBuf,
}

fn accessd(state: &Path) -> Command {
    let binary = std::env::var_os("VW_PAIRING_PROVIDER").expect("VW_PAIRING_PROVIDER");
    let mut command = Command::new(binary);
    command.arg("--state-root").arg(state);
    command
}

impl Provider {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().canonicalize().unwrap().join("state");
        for path in [dir.path(), &state] {
            if path == state {
                std::fs::create_dir(path).unwrap();
            }
            std::fs::set_permissions(path, PermissionsExt::from_mode(0o700)).unwrap();
        }
        let setup = accessd(&state)
            .args(["--setup-provider-tls", "--tls-server-ip", "127.0.0.1"])
            .output()
            .unwrap();
        assert!(setup.status.success(), "{setup:?}");
        Self { _dir: dir, state }
    }
    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(&self.state)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                (name, std::fs::read(path).unwrap())
            })
            .collect()
    }
    fn companions(&self) -> Vec<Value> {
        // The provider lists nothing before its first enrollment made this file.
        if !self.state.join("companion-identities.json").exists() {
            return Vec::new();
        }
        let list = accessd(&self.state)
            .arg("--companion-list")
            .output()
            .unwrap();
        assert!(list.status.success(), "{list:?}");
        let list: Value = serde_json::from_slice(&list.stdout).unwrap();
        let companions = list.get("companions").unwrap_or(&list);
        companions.as_array().unwrap().clone()
    }
    /// Another process can take the free port first: then the next one is tried.
    fn pair(&self) -> Mode {
        (0..10)
            .find_map(|_| self.pair_on_a_free_port())
            .expect("a free port")
    }
    fn pair_on_a_free_port(&self) -> Option<Mode> {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let mut child = accessd(&self.state)
            .args(["--companion-pair", "--companion-label", "Mac"])
            .args(["--companion-listen", &format!("127.0.0.1:{port}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        let mut mode = Mode {
            child,
            lines,
            invitation: String::new(),
        };
        let Some(first) = mode.line() else {
            let output = mode.child.wait_with_output().unwrap();
            let errors = String::from_utf8(output.stderr).unwrap();
            assert!(errors.contains("cannot listen"), "{errors}");
            return None;
        };
        let first: Value = serde_json::from_str(&first).unwrap();
        mode.invitation = first["invitation"].as_str().unwrap().into();
        Some(mode)
    }
}

struct Mode {
    child: Child,
    lines: Receiver<String>,
    invitation: String,
}

impl Mode {
    /// The next line, or none when the provider's output has ended.
    fn line(&self) -> Option<String> {
        use std::sync::mpsc::RecvTimeoutError::{Disconnected, Timeout};
        match self.lines.recv_timeout(PATIENCE) {
            Ok(line) => Some(line),
            Err(Disconnected) => None,
            Err(Timeout) => panic!("the provider says nothing"),
        }
    }
    fn event(&mut self, name: &str) -> Value {
        let line = self.line().expect("another line");
        let event: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["event"], name, "{event}");
        event
    }
    fn client(&self) -> PairingClient {
        PairingClient::new(&self.invitation, request())
            .ok()
            .unwrap()
    }
    /// Joined, and the owner is asked for the code.
    fn until_code(&mut self) -> (PairingClient, String) {
        let mut client = self.client();
        let code = code(&mut client);
        assert_eq!(self::code(&mut client), code);
        self.event("code_needed");
        (client, code)
    }
    fn type_line(&mut self, line: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
    }
    fn exit_code(mut self) -> Option<i32> {
        self.child.wait().unwrap().code()
    }
}

fn code(client: &mut PairingClient) -> String {
    match client.poll() {
        Ok(Progress::Waiting { code, label, .. }) => {
            assert_eq!(label, "Mac");
            code
        }
        other => panic!("{other:?}"),
    }
}

/// Asks again after an unreachable provider, until something else comes.
fn next(client: &mut PairingClient) -> Result<Progress, PairingError> {
    let until = Instant::now() + PATIENCE;
    loop {
        match client.poll() {
            Ok(Progress::Waiting { .. }) | Err(PairingError::Unreachable)
                if Instant::now() < until =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// A new key's request, as the Mac companion builds it.
fn request() -> Vec<u8> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = SigningKey::from_slice(&seed).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    let info = request_info(point.as_bytes(), "Mac").unwrap();
    let signature: Signature = key.sign(&info);
    assemble(&info, signature.to_der().as_bytes()).unwrap()
}

#[test]
#[ignore = "needs VW_PAIRING_PROVIDER"]
fn the_real_provider_pairs_this_companion() {
    let provider = Provider::new();
    let mut mode = provider.pair();
    let (mut client, code) = mode.until_code();
    mode.type_line(&code);
    let enrolled = mode.event("enrolled");
    assert_eq!(next(&mut client), Ok(Progress::EnrolledUnconfirmed));
    client.confirm().unwrap();
    client.received().unwrap();
    assert_eq!(mode.event("finished")["delivery"], "confirmed");
    assert_eq!(mode.exit_code(), Some(0));
    let companions = provider.companions();
    assert_eq!(companions.len(), 1);
    let text = companions[0].to_string();
    assert!(text.contains(enrolled["fingerprint_sha256"].as_str().unwrap()));
}

/// The same as the screens will do it, over the bridge.
#[test]
#[ignore = "needs VW_PAIRING_PROVIDER"]
fn the_bridge_releases_a_provider_only_after_the_owner_confirmed() {
    let provider = Provider::new();
    let mut mode = provider.pair();
    let invitation = mode.invitation.clone();
    let shown = bridge::pairing_inspect(invitation.clone()).unwrap();
    bridge::pairing_begin(invitation.clone(), request()).unwrap();
    let mut progress = bridge::pairing_poll().unwrap();
    let code = progress.code.clone();
    bridge::pairing_poll().unwrap();
    mode.event("code_needed");
    mode.type_line(&code);
    mode.event("enrolled");
    let state = Some(bridge::PairingFailure::State);
    while progress.phase == bridge::PairingPhase::Waiting {
        assert_eq!(bridge::pairing_confirm().err(), state);
        progress = bridge::pairing_poll().unwrap();
    }
    assert_eq!(progress.phase, bridge::PairingPhase::EnrolledUnconfirmed);
    assert_eq!(bridge::pairing_received().err(), state);
    let paired = bridge::pairing_confirm().unwrap();
    assert_eq!((paired.host, paired.port), (shown.host, shown.port));
    assert_eq!(paired.server_pin, shown.server_pin);
    assert!(!paired.certificate.is_empty());
    bridge::pairing_received().unwrap();
    assert_eq!(mode.event("finished")["delivery"], "confirmed");
    assert_eq!(mode.exit_code(), Some(0));

    // Its code was shown: this invitation is spent in this process.
    let again = bridge::pairing_begin(invitation, request());
    assert_eq!(again, Err(bridge::PairingFailure::InvitationUsed));
    assert_eq!(bridge::pairing_poll().err(), state);
}

#[test]
#[ignore = "needs VW_PAIRING_PROVIDER"]
fn a_wrong_code_and_a_second_companion_enroll_nothing() {
    let provider = Provider::new();
    let before = provider.files();

    let mut mode = provider.pair();
    let (mut client, code) = mode.until_code();
    let first = if code.starts_with('0') { '1' } else { '0' };
    mode.type_line(&format!("{first}{}", &code[1..]));
    assert_eq!(
        next(&mut client),
        Ok(Progress::Ended(EndReason::CodeMismatch))
    );
    assert_eq!(mode.event("finished")["reason"], "code_mismatch");
    assert_eq!(mode.exit_code(), Some(7));

    let mut mode = provider.pair();
    let (_first, _code) = mode.until_code();
    assert_eq!(
        mode.client().poll(),
        Ok(Progress::Ended(EndReason::AlreadyUsed))
    );
    assert_eq!(mode.event("finished")["reason"], "duplicate_join");
    assert_eq!(mode.exit_code(), Some(7));
    assert_eq!(provider.files(), before);
}

/// SIGTERM and SIGKILL: before a join, after it, and while the owner types.
#[test]
#[ignore = "needs VW_PAIRING_PROVIDER"]
fn a_signal_or_a_kill_at_any_stage_enrolls_nothing() {
    let provider = Provider::new();
    let before = provider.files();
    for stage in 0..3 {
        for signal in [libc::SIGTERM, libc::SIGKILL] {
            let mut mode = provider.pair();
            let mut client = mode.client();
            if stage > 0 {
                code(&mut client);
            }
            if stage > 1 {
                code(&mut client);
                mode.event("code_needed");
            }
            // SAFETY: signals the child this test started and has not waited for.
            assert_eq!(unsafe { libc::kill(mode.child.id() as i32, signal) }, 0);
            let expected = (signal == libc::SIGTERM).then_some(7);
            assert_eq!(mode.exit_code(), expected, "{stage} {signal}");
            assert_eq!(client.poll(), Err(PairingError::Unreachable));
            assert_eq!(provider.files(), before, "{stage} {signal}");
        }
    }
    // The state is good for another try.
    let mut mode = provider.pair();
    mode.until_code();
}

/// Killed from the moment the right code is typed: enrolled whole or not at all.
#[test]
#[ignore = "needs VW_PAIRING_PROVIDER"]
fn a_kill_while_enrolling_is_all_or_nothing() {
    let provider = Provider::new();
    let mut known = 0;
    for delay in 0..12 {
        let mut mode = provider.pair();
        let (_client, code) = mode.until_code();
        mode.type_line(&code);
        std::thread::sleep(std::time::Duration::from_millis(delay * 8));
        mode.child.kill().unwrap();
        mode.child.wait().unwrap();
        let line = mode.line().unwrap_or_default();
        // The list is whole and readable; an announced enrollment is in it.
        let now = provider.companions().len();
        assert!(now == known || now == known + 1, "{now} after {known}");
        if line.contains("\"enrolled\"") {
            assert_eq!(now, known + 1);
        }
        known = now;
    }
}
