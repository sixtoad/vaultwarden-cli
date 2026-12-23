use super::*;
use serde_json::{json, Value};

const EXPIRY: u64 = 1_800_000_000;
const NOW: u64 = EXPIRY - 570;

fn vector() -> Value {
    serde_json::from_str(include_str!("../../../fixtures/pairing-v1.json")).unwrap()
}
fn text(name: &str) -> String {
    vector()[name].as_str().unwrap().to_owned()
}
fn bytes(name: &str) -> Vec<u8> {
    let text = text(name);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn joiner() -> Joiner {
    Joiner::new(
        Invitation::parse(&text("invitation")).unwrap(),
        bytes("csr"),
        bytes("joiner_nonce").try_into().unwrap(),
        NOW,
    )
    .ok()
    .unwrap()
}
fn feed(joiner: &mut Joiner, reply: &Value) -> Result<Answer, PairingError> {
    joiner.reply(reply.to_string().as_bytes(), NOW)
}
fn sent(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}
/// The invitation with other payload bytes, in canonical base64url.
fn with_payload(change: impl Fn(&mut Vec<u8>)) -> String {
    let mut payload = base64url_decode(&text("invitation")[5..]).unwrap();
    change(&mut payload);
    format!("vwp1.{}", base64url(&payload))
}
fn with_endpoint(endpoint: &str) -> Option<Invitation> {
    Invitation::parse(&with_payload(|payload| {
        payload.truncate(88);
        payload.extend(endpoint.as_bytes());
    }))
}

#[test]
fn the_shared_vector_holds_byte_for_byte() {
    let invitation = Invitation::parse(&text("invitation")).unwrap();
    assert_eq!(invitation.pin_hex(), text("pin"));
    assert_eq!(hex(&invitation.id), text("invitation_id"));
    assert_eq!(hex(invitation.secret.as_ref()), text("secret"));
    assert_eq!(
        invitation.expires_at_unix_seconds,
        vector()["expires_at_unix_seconds"]
    );
    assert_eq!(invitation.endpoint(), text("endpoint"));

    let mut joiner = joiner();
    assert_eq!(sent(&joiner.request()), vector()["join"]);
    let progress = feed(&mut joiner, &vector()["joined"]).unwrap();
    assert_eq!(
        progress,
        Answer::Progress(Progress::Waiting {
            label: text("label"),
            code: text("comparison_code"),
            expires_in_seconds: 570,
        })
    );
    assert_eq!(sent(&joiner.request()), vector()["status"]);
    assert_eq!(
        sent(&joiner.received_request().unwrap()),
        vector()["received"]
    );

    let nonce = bytes("joiner_nonce").try_into().unwrap();
    let provider_nonce = bytes("provider_nonce").try_into().unwrap();
    let mut whole = transcript::full(&joiner.join_bytes(), &text("label"), &provider_nonce);
    assert_eq!(
        hex(&transcript::code_hash(&whole, &nonce)),
        text("transcript_hash")
    );
    crate::provider::keyed::field(&mut whole, &nonce);
    assert_eq!(hex(&whole), text("transcript"));
}

#[test]
fn an_invitation_is_parsed_strictly() {
    let good = text("invitation");
    assert!(Invitation::parse(&format!("\n {good}\r\n")).is_some());
    for bad in [
        String::new(),
        good.replace("vwp1.", "vwe1."),
        good.replace("vwp1.", "https://x/vwp1."),
        good[5..].to_owned(),
        good[..100].to_owned(),
        format!("{good}="),
        format!("{} {}", &good[..20], &good[20..]),
        format!("{good}.AA"),
        "vwp1.".into(),
        // Nothing after the fixed part, and less than it.
        with_payload(|payload| payload.truncate(88)),
        with_payload(|payload| payload.truncate(40)),
        with_payload(|payload| payload.extend([b'0'; 400])),
        with_payload(|payload| payload.push(0xff)),
        "A".repeat(1 << 20),
    ] {
        assert!(Invitation::parse(&bad).is_none(), "{bad:.80}");
    }
}

#[test]
fn an_endpoint_has_one_spelling() {
    for (endpoint, host, port) in [
        ("192.168.1.20:8443", "192.168.1.20", 8443),
        ("[fd00::5]:1", "fd00::5", 1),
        ("[::1]:1", "::1", 1),
        ("127.0.0.1:1", "127.0.0.1", 1),
        ("10.0.0.1:1", "10.0.0.1", 1),
        ("172.31.0.1:1", "172.31.0.1", 1),
        ("100.64.0.1:1", "100.64.0.1", 1),
        ("laptop.lan:65535", "laptop.lan", 65535),
    ] {
        let parsed = with_endpoint(endpoint).expect(endpoint);
        assert_eq!((parsed.host.as_str(), parsed.port), (host, port));
        assert_eq!(parsed.endpoint(), endpoint);
    }
    let name = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
    let longest = format!("{name}:65535");
    assert!(with_endpoint(&longest).is_some());
    for bad in [
        "192.168.1.20",
        "192.168.1.20:",
        // No provider listens on a public address.
        "8.8.8.8:1",
        "100.128.0.1:1",
        "0.0.0.0:1",
        "[2001:db8::5]:1",
        "[fe80::5]:1",
        "[::ffff:192.168.1.20]:1",
        "192.168.1.20:0",
        "192.168.1.20:08443",
        "192.168.1.20:+1",
        "192.168.1.20:65536",
        "192.168.001.20:1",
        "192.168.1.256:1",
        "fd00::5:1",
        "[fd00:0::5]:1",
        "[FD00::5]:1",
        "[192.168.1.20]:1",
        "[fd00::5%en0]:1",
        "Laptop.lan:1",
        "laptop..lan:1",
        "-laptop.lan:1",
        "user@laptop.lan:1",
        "laptop.lan/x:1",
        "https://laptop.lan:1",
        " laptop.lan:1",
        ":1",
    ] {
        assert!(with_endpoint(bad).is_none(), "{bad}");
    }
}

#[test]
fn an_expired_invitation_or_an_unusable_request_starts_nothing() {
    let start = |csr: Vec<u8>, now: u64| {
        let invitation = Invitation::parse(&text("invitation")).unwrap();
        Joiner::new(invitation, csr, [1; 32], now).err()
    };
    assert_eq!(vector()["expires_at_unix_seconds"], EXPIRY);
    assert_eq!(start(vec![1], EXPIRY - 1), None);
    assert_eq!(start(vec![1], EXPIRY), Some(PairingError::Expired));
    // Ten minutes is the longest life, and as much is forgiven to this clock.
    assert_eq!(start(vec![1], EXPIRY - 1200), None);
    assert_eq!(start(vec![1], EXPIRY - 1201), Some(PairingError::Clock));
    assert_eq!(start(vec![], NOW), Some(PairingError::Request));
    assert_eq!(start(vec![0; 8193], NOW), Some(PairingError::Request));
}

/// Late in an invitation's life a slow clock looks right until the provider
/// says how much time is really left.
#[test]
fn a_slow_clock_is_told_before_a_code_is_shown() {
    let mut joined = vector()["joined"].clone();
    joined["expires_in_seconds"] = json!(100);
    let at = |now: u64| joiner().reply(joined.to_string().as_bytes(), now).err();
    assert_eq!(at(EXPIRY - 700), None);
    assert_eq!(at(EXPIRY - 701), Some(PairingError::Clock));
    // Ahead is no problem for the certificate.
    assert_eq!(at(EXPIRY + 5000), None);
}

#[test]
fn no_code_is_shown_before_the_provider_proved_the_secret() {
    for (name, value) in [
        ("provider_mac", json!("A".repeat(43))),
        ("provider_nonce", json!("A".repeat(43))),
        ("label", json!("Another Mac")),
    ] {
        let mut reply = vector()["joined"].clone();
        reply[name] = value;
        let mut joiner = joiner();
        assert_eq!(
            feed(&mut joiner, &reply),
            Err(PairingError::ProviderProof),
            "{name}"
        );
        assert_eq!(joiner.received_request(), Err(PairingError::State));
    }
}

#[test]
fn a_changed_invitation_makes_another_proof() {
    let genuine = sent(&joiner().request())["mac"].clone();
    // The pin, the id, the secret, the expiry and the endpoint.
    for at in [0, 32, 48, 87, 96] {
        let changed = with_payload(|payload| payload[at] ^= 1);
        let joiner = Joiner::new(
            Invitation::parse(&changed).unwrap(),
            bytes("csr"),
            bytes("joiner_nonce").try_into().unwrap(),
            NOW,
        )
        .ok()
        .unwrap();
        assert_ne!(sent(&joiner.request())["mac"], genuine, "{at}");
    }
}

#[test]
fn a_reply_outside_the_protocol_is_refused() {
    let joined = vector()["joined"].clone();
    let change = |change: &dyn Fn(&mut Value)| {
        let mut reply = joined.clone();
        change(&mut reply);
        reply.to_string()
    };
    for bad in [
        "".to_owned(),
        "{}".into(),
        "[]".into(),
        change(&|r| r["version"] = json!(2)),
        change(&|r| r["extra"] = json!(1)),
        change(&|r| r["result"] = json!("other")),
        change(&|r| r["label"] = json!("caf\u{e9}")),
        change(&|r| r["label"] = json!("")),
        change(&|r| r["provider_nonce"] = json!("AA")),
        change(&|r| r["provider_mac"] = json!("A".repeat(44))),
        change(&|r| r["expires_in_seconds"] = json!(601)),
        joined.to_string().replacen('{', r#"{"version":1,"#, 1),
        // Not before a join was answered.
        r#"{"result":"waiting","version":1,"expires_in_seconds":1}"#.into(),
        r#"{"result":"enrolled","version":1,"certificate":"AQ","client_ca":"AQ","server_ca":"AQ"}"#
            .into(),
        r#"{"result":"ended","version":1,"reason":"because"}"#.into(),
    ] {
        assert_eq!(
            joiner().reply(bad.as_bytes(), NOW),
            Err(PairingError::Response),
            "{bad}"
        );
    }
    let mut joiner = joiner();
    feed(&mut joiner, &joined).unwrap();
    // A second `joined` could swap the code; and certificates are bounded.
    assert_eq!(feed(&mut joiner, &joined), Err(PairingError::Response));
    for certificate in ["", "A", "not base64", &"A".repeat(12_000)] {
        let reply = json!({
            "result": "enrolled", "version": 1,
            "certificate": certificate, "client_ca": "AQ", "server_ca": "AQ",
        });
        assert_eq!(feed(&mut joiner, &reply), Err(PairingError::Response));
    }
}

#[test]
fn every_end_has_its_reason() {
    for (result, reason, end) in [
        ("ended", "code_mismatch", EndReason::CodeMismatch),
        ("ended", "code_not_entered", EndReason::CodeNotEntered),
        ("ended", "duplicate_join", EndReason::DuplicateJoin),
        ("ended", "too_many_failures", EndReason::TooManyFailures),
        ("ended", "expired", EndReason::Expired),
        ("ended", "cancelled", EndReason::Cancelled),
        ("ended", "unavailable", EndReason::Unavailable),
        (
            "rejected",
            "invalid_invitation",
            EndReason::InvalidInvitation,
        ),
        ("rejected", "invalid_request", EndReason::InvalidRequest),
        ("rejected", "already_used", EndReason::AlreadyUsed),
    ] {
        let reply = json!({"result": result, "version": 1, "reason": reason});
        assert_eq!(
            feed(&mut joiner(), &reply),
            Ok(Answer::Progress(Progress::Ended(end)))
        );
    }
}
