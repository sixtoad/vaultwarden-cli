//! The bridge calls around the pairing client: one session, closed codes.
use companion_core::api::pairing::*;

fn vector(name: &str) -> String {
    let text = include_str!("../../fixtures/pairing-v1.json");
    let vector: serde_json::Value = serde_json::from_str(text).unwrap();
    vector[name].as_str().unwrap().to_owned()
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
    let nothing = || {
        assert_eq!(pairing_poll().err(), Some(PairingFailure::State));
        assert_eq!(pairing_received().err(), Some(PairingFailure::State));
    };
    nothing();
    let expiry = 1_800_000_000;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // The vector's invitation is good until January 2027.
    if now < expiry {
        pairing_begin(vector("invitation"), vec![1]).unwrap();
        assert_eq!(pairing_received().err(), Some(PairingFailure::State));
    }
    // A failed start drops the pairing before it.
    assert_eq!(
        pairing_begin("vwp1.AA".into(), vec![1]),
        Err(PairingFailure::Invitation)
    );
    nothing();
    pairing_discard();
    nothing();
}
