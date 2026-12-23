//! The bridge calls around the pairing client: one session, closed codes. The
//! whole exchange over the bridge is in `pairing_provider.rs`.
use companion_core::api::pairing::*;
use std::net::TcpListener;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The bridge has one session in a process, and these tests share it.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn vector(name: &str) -> String {
    let text = include_str!("../../fixtures/pairing-v1.json");
    let vector: serde_json::Value = serde_json::from_str(text).unwrap();
    vector[name].as_str().unwrap().to_owned()
}

/// The vector's invitation with an expiry in five minutes, for this port.
fn invitation(port: u16) -> String {
    use companion_core::provider::approval_v2::{base64url, base64url_decode};
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let mut payload = base64url_decode(&vector("invitation")[5..]).unwrap();
    payload.truncate(80);
    payload.extend((now + 300).to_be_bytes());
    payload.extend(format!("127.0.0.1:{port}").bytes());
    format!("vwp1.{}", base64url(&payload))
}

#[test]
fn an_invitation_can_be_shown_before_anything_is_sent() {
    let shown = pairing_inspect(vector("invitation")).unwrap();
    assert_eq!(shown.endpoint, "192.168.1.20:8443");
    assert_eq!((shown.host.as_str(), shown.port), ("192.168.1.20", 8443));
    assert_eq!(shown.server_pin, vector("pin"));
    assert_eq!(shown.expires_at_unix_seconds, 1_800_000_000);
    assert!(pairing_inspect("vwe1.AA.AA".into()).is_none());
}

#[test]
fn there_is_one_session_and_a_refused_one_leaves_none() {
    let _alone = alone();
    let state = Some(PairingFailure::State);
    let nothing = || {
        assert_eq!(pairing_poll().err(), state);
        assert_eq!(pairing_confirm().err(), state);
        assert_eq!(pairing_received().err(), state);
    };
    nothing();
    pairing_begin(invitation(1), vec![1]).unwrap();
    assert_eq!(pairing_confirm().err(), state);
    assert_eq!(pairing_received().err(), state);
    // A failed start drops the pairing before it.
    assert_eq!(
        pairing_begin("vwp1.AA".into(), vec![1]),
        Err(PairingFailure::Invitation)
    );
    nothing();
    pairing_discard();
    nothing();
}

#[test]
fn nothing_waits_for_a_poll_but_the_poll() {
    let _alone = alone();
    // It accepts and says nothing, so the poll takes its five seconds.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    pairing_begin(invitation(port), vec![1]).unwrap();
    let poll = std::thread::spawn(|| {
        let result = pairing_poll().err();
        (result, Instant::now())
    });
    let _connection = silent.accept().unwrap();
    pairing_discard();
    // A new pairing begins beside it, and the old answer does not reach it.
    pairing_begin(invitation(1), vec![1]).unwrap();
    let began = Instant::now();
    let (result, polled) = poll.join().unwrap();
    assert!(began < polled);
    assert_eq!(result, Some(PairingFailure::State));
    assert_eq!(pairing_poll().err(), Some(PairingFailure::Unreachable));
    assert!(began.elapsed() < Duration::from_secs(60));
    pairing_discard();
}
