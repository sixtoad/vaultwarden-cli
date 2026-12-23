//! The mode over real TLS on loopback, with a short clock.
use super::*;
use crate::access::pairing::test_joiner::{TestJoiner, other_code};
use crate::adapters::companion_identity::{STORE_FILE, administrator, list, stopped_provider};
use crate::adapters::csr::tests::P256Request;
use crate::adapters::provider_setup::{PROVIDER_CERT, SERVER_CA};
use crate::adapters::provider_tls::provider_tls;
use crate::adapters::provider_tls::tests::{openssl, request, state_root};
use client::{Client, raw_post};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;

mod client;
mod hostile;
mod refusals;

pub(super) const LIMITS: Limits = Limits {
    serving: Duration::from_secs(60),
    collection: Duration::from_secs(1),
    after_sent: Duration::from_millis(100),
    farewell: Duration::from_millis(300),
};

/// A stopped provider with its identity for 127.0.0.1.
pub(super) struct Provider {
    _dir: tempfile::TempDir,
    pub(super) state: PathBuf,
    pub(super) openssl: PathBuf,
}

pub(super) fn provider() -> Provider {
    let openssl = openssl().expect("these tests need openssl");
    let (dir, state) = state_root();
    provider_tls(&request(&state, openssl.clone())).unwrap();
    Provider {
        _dir: dir,
        state,
        openssl,
    }
}

impl Provider {
    pub(super) fn request(&self) -> PairRequest {
        PairRequest {
            state_root: self.state.clone(),
            openssl: self.openssl.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            host: None,
            label: "Mac".into(),
        }
    }
    /// Every file and its bytes.
    pub(super) fn files(&self) -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(&self.state)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                (name, std::fs::read(path).unwrap())
            })
            .collect()
    }
}

/// The mode on its own thread, as its console sees it.
pub(super) struct Running {
    pub(super) events: Receiver<Value>,
    pub(super) keys: Option<Sender<ConsoleInput>>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) invitation: String,
    pub(super) client: Client,
    thread: JoinHandle<Result<Outcome, ProviderSetupError>>,
}

pub(super) fn start(provider: &Provider, request: PairRequest, limits: Limits) -> Running {
    let (keys, input) = channel();
    let (out, events) = channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let thread = std::thread::spawn(move || {
        pair(&request, limits, &input, &stopped, &mut |event| {
            out.send(serde_json::from_str(&event.line()).unwrap())
                .is_ok()
        })
    });
    let first: Value = events.recv().expect("an invitation");
    assert_eq!(first["event"], "invitation");
    assert_eq!(first["version"], 1);
    Running {
        client: Client::new(&provider.state, first["endpoint"].as_str().unwrap()),
        invitation: first["invitation"].as_str().unwrap().into(),
        events,
        keys: Some(keys),
        stop,
        thread,
    }
}

impl Running {
    pub(super) fn event(&self) -> Value {
        self.events
            .recv_timeout(Duration::from_secs(20))
            .expect("an event")
    }
    pub(super) fn type_line(&self, line: &str) {
        let line = ConsoleInput::Line(Zeroizing::new(line.into()));
        self.keys.as_ref().unwrap().send(line).unwrap();
    }
    pub(super) fn joiner(&self) -> TestJoiner {
        TestJoiner::new(&self.invitation, P256Request::new().der(), [5; 32])
    }
    /// Joined, opened, and the console asked: the joiner and its code.
    pub(super) fn until_code(&self) -> (TestJoiner, String) {
        let mut joiner = self.joiner();
        let code = joiner.joined(&self.client.ok(&joiner.join()));
        assert_eq!(self.client.ok(&joiner.status())["result"], "waiting");
        assert_eq!(self.event(), json!({"version": 1, "event": "code_needed"}));
        (joiner, code)
    }
    pub(super) fn finish(self) -> Result<Outcome, ProviderSetupError> {
        self.thread.join().unwrap()
    }
    pub(super) fn not_paired(self, reason: EndReason) {
        let last = self.event();
        assert_eq!(
            last,
            json!({
                "version": 1, "event": "finished",
                "outcome": "not_paired", "reason": reason.name(),
            })
        );
        assert_eq!(self.finish(), Ok(Outcome::NotPaired { reason }));
    }
}

#[test]
fn pairs_one_companion_that_is_never_an_administrator() {
    use rustls::pki_types::{CertificateDer, UnixTime, pem::PemObject};
    let provider = provider();
    let before = provider.files();
    let running = start(&provider, provider.request(), LIMITS);
    // The provider cannot start, and no other setup mode runs, meanwhile.
    assert!(stopped_provider(&provider.state).is_err());
    running.type_line("1234-5678");
    assert_eq!(running.event()["event"], "code_not_expected");

    let (joiner, code) = running.until_code();
    running.type_line("soon");
    assert_eq!(
        running.event(),
        json!({"version": 1, "event": "code_invalid", "tries_left": 4})
    );
    assert_eq!(provider.files(), before, "nothing before the code");
    running.type_line(&code);
    let enrolled = running.event();
    assert_eq!(enrolled["event"], "enrolled");
    assert_eq!(enrolled["label"], "Mac");
    let fingerprint = enrolled["fingerprint_sha256"].as_str().unwrap().to_owned();

    // A reply that got lost is fetched again on another connection.
    let reply = running.client.ok(&joiner.status());
    assert_eq!(running.client.ok(&joiner.status()), reply);
    assert_eq!(running.client.ok(&joiner.received()), reply);
    assert_eq!(
        running.event(),
        json!({
            "version": 1, "event": "finished",
            "outcome": "paired", "delivery": "confirmed",
        })
    );
    assert_eq!(
        running.finish(),
        Ok(Outcome::Paired {
            delivery: Delivery::Confirmed
        })
    );

    let der = |name: &str| decode(reply[name].as_str().unwrap());
    let pem = |name: &str| {
        let bytes = std::fs::read(provider.state.join(name)).unwrap();
        CertificateDer::from_pem_slice(&bytes).unwrap().to_vec()
    };
    assert_eq!(der("client_ca"), pem("companion-ca.pem"));
    assert_eq!(der("server_ca"), pem(SERVER_CA));
    let certificate = der("certificate");
    assert_eq!(
        crate::adapters::provider_setup::sha256_hex(&certificate),
        fingerprint
    );
    // The provider's listener would accept it, and does not administer with it.
    crate::adapters::companion_identity::verifier(&provider.state.join("companion-ca.pem"))
        .unwrap()
        .verify_client_cert(&CertificateDer::from(certificate), &[], UnixTime::now())
        .unwrap();
    let companions = list(&provider.state).unwrap();
    assert_eq!(companions.len(), 1);
    assert_eq!(companions[0].fingerprint, fingerprint);
    assert!(!administrator(
        &provider.state.join(STORE_FILE),
        &fingerprint
    ));
    // Only the registry is new, and the provider can start again.
    let mut after = provider.files();
    after.remove(STORE_FILE).unwrap();
    assert_eq!(after, before);
    drop(stopped_provider(&provider.state).unwrap());
}

pub(super) fn decode(value: &str) -> Vec<u8> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.decode(value).unwrap()
}

#[test]
fn a_wrong_code_enrolls_nothing_and_tells_the_joiner_why() {
    let provider = provider();
    let before = provider.files();
    let limits = Limits {
        farewell: Duration::from_secs(20),
        ..LIMITS
    };
    let running = start(&provider, provider.request(), limits);
    let (joiner, code) = running.until_code();
    running.type_line(&other_code(&code));
    // The mode stays for this answer, then ends without the 20 seconds.
    loop {
        let reply = running.client.ok(&joiner.status());
        if reply["result"] != "waiting" {
            assert_eq!(reply["result"], "ended");
            assert_eq!(reply["reason"], "code_mismatch");
            break;
        }
    }
    running.not_paired(EndReason::CodeMismatch);
    assert_eq!(provider.files(), before);
}

#[test]
fn a_second_join_ends_the_mode_with_nothing_enrolled() {
    let provider = provider();
    let before = provider.files();
    let running = start(&provider, provider.request(), LIMITS);
    let (_first, code) = running.until_code();
    let second = running.client.ok(&running.joiner().join());
    assert_eq!(second["result"], "rejected");
    assert_eq!(second["reason"], "already_used");
    running.type_line(&code);
    running.not_paired(EndReason::DuplicateJoin);
    assert_eq!(provider.files(), before);
}

#[test]
fn a_repeated_join_after_a_dropped_connection_is_the_same_join() {
    let provider = provider();
    let running = start(&provider, provider.request(), LIMITS);
    let joiner = running.joiner();
    // Sent, and the connection dropped before the answer was read.
    running.client.send_and_drop(&joiner.join());
    let first = running.client.ok(&joiner.join());
    assert_eq!(first["result"], "joined");
    assert_eq!(
        running.client.ok(&joiner.join())["provider_nonce"],
        first["provider_nonce"]
    );
    running.stop.store(true, Ordering::Release);
    running.not_paired(EndReason::Cancelled);
}

#[test]
fn it_expires_before_a_join_and_while_it_waits_for_the_code() {
    let provider = provider();
    let before = provider.files();
    let expired = Limits {
        serving: Duration::ZERO,
        ..LIMITS
    };
    start(&provider, provider.request(), expired).not_paired(EndReason::Expired);

    let soon = Limits {
        serving: Duration::from_secs(3),
        ..LIMITS
    };
    let running = start(&provider, provider.request(), soon);
    let _joined = running.until_code();
    running.not_paired(EndReason::Expired);
    assert_eq!(provider.files(), before);
}

#[test]
fn a_console_that_closes_or_a_signal_cancels_at_every_stage() {
    let provider = provider();
    let before = provider.files();
    for joined in [false, true] {
        for signal in [false, true] {
            let mut running = start(&provider, provider.request(), LIMITS);
            if joined {
                running.until_code();
            }
            if signal {
                running.stop.store(true, Ordering::Release);
            } else {
                running.keys = None;
            }
            running.not_paired(EndReason::Cancelled);
            assert_eq!(provider.files(), before);
        }
    }
}

#[test]
fn an_invitation_that_could_not_be_shown_is_not_served() {
    let provider = provider();
    let (_keys, input) = channel();
    let stop = AtomicBool::new(false);
    let outcome = pair(&provider.request(), LIMITS, &input, &stop, &mut |_event| {
        false
    });
    assert_eq!(
        outcome,
        Ok(Outcome::NotPaired {
            reason: EndReason::Cancelled
        })
    );
}

#[test]
fn an_issuing_failure_enrolls_nothing() {
    let provider = provider();
    let before = provider.files();
    let mut request = provider.request();
    request.openssl = "/usr/bin/false".into();
    let running = start(&provider, request, LIMITS);
    let (joiner, code) = running.until_code();
    running.type_line(&code);
    assert_eq!(running.event()["reason"], "unavailable");
    assert!(matches!(
        running.finish(),
        Err(ProviderSetupError::Failed(_))
    ));
    drop(joiner);
    assert_eq!(provider.files(), before);
}

#[test]
fn an_enrollment_nobody_collects_is_reported_as_such() {
    let provider = provider();
    let limits = Limits {
        serving: Duration::from_secs(5),
        ..LIMITS
    };
    let running = start(&provider, provider.request(), limits);
    let (_joiner, code) = running.until_code();
    running.type_line(&code);
    assert_eq!(running.event()["event"], "enrolled");
    // The console may be gone by now; the enrollment stands.
    running.stop.store(true, Ordering::Release);
    assert_eq!(running.event()["delivery"], "none");
    assert_eq!(list(&provider.state).unwrap().len(), 1);

    // Fetched but never confirmed: it ends after `after_sent`.
    let running = start(&provider, provider.request(), LIMITS);
    let (joiner, code) = running.until_code();
    running.type_line(&code);
    assert_eq!(running.event()["event"], "enrolled");
    running.client.ok(&joiner.status());
    assert_eq!(running.event()["delivery"], "sent");
}

#[test]
fn the_default_limits_stay_within_ten_minutes() {
    let limits = Limits::default();
    assert_eq!(limits.serving, Duration::from_secs(600));
    assert!(limits.collection + limits.farewell < limits.serving);
}

#[test]
fn typed_lines_are_bounded_and_whole() {
    let long = "1".repeat(200);
    let input = format!("1234-5678\r\n\n{long}\n 12345678 \n\u{e9}\n8765-43");
    let (sender, lines) = channel();
    console::read_lines(std::io::Cursor::new(input), &sender);
    drop(sender);
    let read: Vec<_> = lines
        .iter()
        .map(|line| match line {
            ConsoleInput::Line(text) => Some(text.to_string()),
            ConsoleInput::Closed => None,
        })
        .collect();
    let line = |text: &str| Some(text.to_owned());
    // The last line has no end: it is the console closing, not a code.
    assert_eq!(
        read,
        [
            line("1234-5678"),
            line(""),
            line(""),
            line("12345678"),
            line("\u{e9}"),
            None
        ]
    );
}
