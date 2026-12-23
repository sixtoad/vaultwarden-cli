use super::invitation::{Invitation, endpoint};
use super::session::{Issued, PairingSession, Typed};
use super::test_joiner::{TestJoiner, other_code, parse};
use super::wire::{PairMessage, PairReply};
use super::*;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const LIFE: Duration = Duration::from_secs(570);
const PROVIDER_NONCE: [u8; 32] = [0x99; 32];

fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn invitation(secret: u8) -> Invitation {
    Invitation::new(
        [1; 32],
        [2; 16],
        Zeroizing::new([secret; 32]),
        1_800_000_000,
        "10.0.0.5:8443".into(),
    )
}

/// Accepts any request but `bad`.
fn session() -> PairingSession {
    PairingSession::new(invitation(3), "Mac".into(), LIFE, |csr| csr != b"bad")
}

fn joiner(csr: &[u8]) -> TestJoiner {
    TestJoiner::new(&invitation(3).encode(), csr.to_vec(), [5; 32])
}

fn send_at(session: &mut PairingSession, message: &Value, now: Duration) -> Option<Value> {
    let message: PairMessage = serde_json::from_value(message.clone()).ok()?;
    let reply = session.handle(&message, now, PROVIDER_NONCE)?;
    Some(serde_json::to_value(reply).unwrap())
}

fn send(session: &mut PairingSession, message: &Value) -> Value {
    send_at(session, message, at(1)).expect("a well-formed message")
}

/// Joined and opened: the code the joiner shows.
fn opened(session: &mut PairingSession, joiner: &mut TestJoiner) -> String {
    let code = joiner.joined(&send(session, &joiner.join()));
    assert!(!session.code_expected());
    assert_eq!(send(session, &joiner.status())["result"], "waiting");
    assert!(session.code_expected());
    code
}

fn rejected(reason: &str) -> Value {
    json!({"result": "rejected", "version": 1, "reason": reason})
}
fn ended(reason: &str) -> Value {
    json!({"result": "ended", "version": 1, "reason": reason})
}

fn issued() -> Issued {
    Issued {
        certificate: vec![1],
        client_ca: vec![2],
        server_ca: vec![3],
    }
}

#[test]
fn the_shared_vector_holds_byte_for_byte() {
    let vector: Value =
        serde_json::from_str(include_str!("../../../companion/fixtures/pairing-v1.json")).unwrap();
    let text = |name: &str| vector[name].as_str().unwrap().to_owned();
    let hex = crate::access::enrollment::hex;
    let expiry = vector["expires_at_unix_seconds"].as_u64().unwrap();

    let parsed = parse(&text("invitation"));
    assert_eq!(hex(&parsed.pin), text("pin"));
    assert_eq!(hex(&parsed.id), text("invitation_id"));
    assert_eq!(hex(parsed.secret.as_ref()), text("secret"));
    assert_eq!(parsed.expires_at_unix_seconds, expiry);
    assert_eq!(parsed.endpoint, text("endpoint"));
    assert_eq!(*parsed.encode(), text("invitation"));

    let bytes = |name: &str| -> Vec<u8> {
        let text = text(name);
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    let nonce: [u8; 32] = bytes("joiner_nonce").try_into().unwrap();
    let provider_nonce: [u8; 32] = bytes("provider_nonce").try_into().unwrap();
    let mut joiner = TestJoiner::new(&text("invitation"), bytes("csr"), nonce);
    let commitment = transcript::commitment(&nonce);
    let mut whole = transcript::full(
        &transcript::join(&parsed, &joiner.csr, &commitment),
        &text("label"),
        &provider_nonce,
    );
    assert_eq!(
        hex(&transcript::code_hash(&whole, &nonce)),
        text("transcript_hash")
    );
    crate::access::enrollment::transcript::field(&mut whole, &nonce);
    assert_eq!(hex(&whole), text("transcript"));

    // The provider's own half, driven by the vector's messages.
    let mut session = PairingSession::new(parsed, text("label"), LIFE, |csr| {
        crate::adapters::csr::parse_companion_csr(csr).is_ok()
    });
    assert_eq!(joiner.join(), vector["join"]);
    let join: PairMessage = serde_json::from_value(vector["join"].clone()).unwrap();
    let reply = session.handle(&join, at(0), provider_nonce).unwrap();
    let reply = serde_json::to_value(reply).unwrap();
    assert_eq!(reply, vector["joined"]);
    assert_eq!(joiner.joined(&reply), text("comparison_code"));
    assert_eq!(joiner.status(), vector["status"]);
    assert_eq!(joiner.received(), vector["received"]);
    assert_eq!(send(&mut session, &vector["status"])["result"], "waiting");
    assert!(matches!(
        session.type_code(&text("comparison_code"), at(1)),
        Typed::Matched { csr } if csr == joiner.csr
    ));
    session.enrolled(issued());
    assert_eq!(
        send(&mut session, &vector["received"])["result"],
        "enrolled"
    );
    assert!(session.received());
}

#[test]
fn an_endpoint_has_one_spelling() {
    assert_eq!(endpoint("10.0.0.5", 8443), "10.0.0.5:8443");
    assert_eq!(endpoint("fd00::5", 8443), "[fd00::5]:8443");
    assert_eq!(endpoint("laptop.lan", 1), "laptop.lan:1");
}

#[test]
fn only_the_right_code_after_the_opening_leads_to_an_enrollment() {
    let (mut session, mut joiner) = (session(), joiner(b"csr"));
    // Before a join, and before the joiner opened its nonce, a line is no attempt.
    assert_eq!(session.type_code("1234-5678", at(1)), Typed::NotExpected);
    let code = joiner.joined(&send(&mut session, &joiner.join()));
    assert_eq!(session.type_code(&code, at(1)), Typed::NotExpected);
    send(&mut session, &joiner.status());

    assert_eq!(
        session.type_code(&code, at(1)),
        Typed::Matched {
            csr: b"csr".to_vec()
        }
    );
    // Committing: the joiner waits, nobody else gets in, expiry is over.
    assert_eq!(send(&mut session, &joiner.status())["result"], "waiting");
    let early = send(&mut session, &joiner.received());
    assert_eq!(early["result"], "waiting");
    assert!(!session.received());
    session.expire(LIFE);
    session.enrolled(issued());
    let enrolled = json!({
        "result": "enrolled", "version": 1,
        "certificate": "AQ", "client_ca": "Ag", "server_ca": "Aw",
    });
    // A dropped reply is simply asked for again.
    for _ in 0..3 {
        assert_eq!(send(&mut session, &joiner.status()), enrolled);
    }
    assert!(!session.received());
    assert_eq!(send(&mut session, &joiner.received()), enrolled);
    assert!(session.received());
}

#[test]
fn a_wrong_code_ends_it_at_once_and_the_right_one_no_longer_helps() {
    let (mut session, mut joiner) = (session(), joiner(b"csr"));
    let code = opened(&mut session, &mut joiner);
    assert_eq!(session.type_code(&other_code(&code), at(2)), Typed::Ended);
    assert_eq!(session.end_reason(), Some(EndReason::CodeMismatch));
    assert_eq!(session.type_code(&code, at(2)), Typed::NotExpected);
    session.enrolled(issued());
    assert_eq!(send(&mut session, &joiner.status()), ended("code_mismatch"));
    assert_eq!(send(&mut session, &joiner.join()), ended("code_mismatch"));
}

#[test]
fn malformed_lines_are_not_attempts_but_are_bounded() {
    let (mut session, mut joiner) = (session(), joiner(b"csr"));
    let code = opened(&mut session, &mut joiner);
    for (line, left) in [("", 4), ("1234", 3), ("12345678x", 2)] {
        assert_eq!(session.type_code(line, at(2)), Typed::Malformed { left });
    }
    let spelled = code.replace('-', " ");
    assert!(matches!(
        session.type_code(&spelled, at(2)),
        Typed::Matched { .. }
    ));

    let (mut session, mut joiner) = (super::tests::session(), super::tests::joiner(b"csr"));
    opened(&mut session, &mut joiner);
    for _ in 0..4 {
        session.type_code("no", at(2));
    }
    assert_eq!(session.type_code("no", at(2)), Typed::Ended);
    assert_eq!(session.end_reason(), Some(EndReason::CodeNotEntered));
}

#[test]
fn the_same_join_repeats_its_reply_and_another_ends_the_mode() {
    let (mut session, mut first) = (session(), joiner(b"csr"));
    let reply = send(&mut session, &first.join());
    let again: PairMessage = serde_json::from_value(first.join()).unwrap();
    // The nonce of the first reply stays, whatever randomness comes with it.
    let again = session.handle(&again, at(1), [0x11; 32]).unwrap();
    assert_eq!(serde_json::to_value(again).unwrap(), reply);
    let code = first.joined(&reply);
    send(&mut session, &first.status());

    // Another key, or the same key with another nonce: a second join.
    let second = joiner(b"other");
    assert_eq!(send(&mut session, &second.join()), rejected("already_used"));
    assert_eq!(session.end_reason(), Some(EndReason::DuplicateJoin));
    assert_eq!(session.type_code(&code, at(2)), Typed::NotExpected);
    assert_eq!(send(&mut session, &first.status()), ended("duplicate_join"));

    let mut session = super::tests::session();
    send(&mut session, &first.join());
    let mut renonced = joiner(b"csr");
    renonced.nonce = [6; 32];
    send(&mut session, &renonced.join());
    assert_eq!(session.end_reason(), Some(EndReason::DuplicateJoin));
}

#[test]
fn a_join_after_the_right_code_changes_nothing() {
    let (mut session, mut first) = (session(), joiner(b"csr"));
    let code = opened(&mut session, &mut first);
    session.type_code(&code, at(2));
    for _ in 0..2 {
        assert_eq!(
            send(&mut session, &joiner(b"other").join()),
            rejected("already_used")
        );
        assert_eq!(send(&mut session, &first.join()), rejected("already_used"));
        session.enrolled(issued());
    }
    assert_eq!(session.end_reason(), None);
    assert_eq!(send(&mut session, &first.status())["result"], "enrolled");
}

#[test]
fn wrong_proofs_are_refused_alike_and_the_third_ends_the_mode() {
    let mut session = session();
    let wrong = TestJoiner::new(&invitation(4).encode(), b"csr".to_vec(), [5; 32]);
    for _ in 0..2 {
        assert_eq!(
            send(&mut session, &wrong.join()),
            rejected("invalid_invitation")
        );
        assert_eq!(session.end_reason(), None);
    }
    assert_eq!(
        send(&mut session, &wrong.join()),
        rejected("invalid_invitation")
    );
    assert_eq!(session.end_reason(), Some(EndReason::TooManyFailures));
    assert_eq!(
        send(&mut session, &joiner(b"csr").join()),
        ended("too_many_failures")
    );
}

#[test]
fn a_stranger_without_the_id_cannot_end_the_mode() {
    let mut session = session();
    let mut stranger = joiner(b"csr").join();
    stranger["invitation_id"] = json!("AAAAAAAAAAAAAAAAAAAAAA");
    for _ in 0..10 {
        assert_eq!(
            send(&mut session, &stranger),
            rejected("invalid_invitation")
        );
    }
    assert_eq!(session.end_reason(), None);
    joiner(b"csr").joined(&send(&mut session, &joiner(b"csr").join()));
}

#[test]
fn every_joined_value_is_bound_by_the_proof() {
    let genuine = joiner(b"csr").join();
    for (name, value) in [
        ("csr", json!("b3RoZXI")),
        ("commitment", json!("A".repeat(43))),
        ("mac", json!("A".repeat(43))),
    ] {
        let mut session = session();
        let mut changed = genuine.clone();
        changed[name] = value;
        assert_eq!(
            send(&mut session, &changed),
            rejected("invalid_invitation"),
            "{name}"
        );
        assert!(!session.joined());
    }
    // An invitation changed on its way: expiry, endpoint or pin.
    let change: [fn(&mut Invitation); 3] = [
        |i| i.expires_at_unix_seconds += 1,
        |i| i.endpoint = "10.0.0.6:8443".into(),
        |i| i.pin[0] ^= 1,
    ];
    for change in change {
        let mut tampered = joiner(b"csr");
        change(&mut tampered.invitation);
        assert_eq!(
            send(&mut session(), &tampered.join()),
            rejected("invalid_invitation")
        );
    }
}

#[test]
fn a_later_message_needs_the_opening_and_its_own_token() {
    let (mut fresh, mut joiner) = (session(), joiner(b"csr"));
    joiner.joined(&send(&mut fresh, &joiner.join()));
    let status = joiner.status();
    let mut swapped = joiner.received();
    swapped["command"] = json!("pair_status");
    let mut unopened = status.clone();
    unopened["joiner_nonce"] = json!("A".repeat(43));
    let mut forged = status.clone();
    forged["token"] = json!("A".repeat(43));
    for bad in [swapped, unopened, forged] {
        let mut session = session();
        send(&mut session, &joiner.join());
        assert_eq!(send(&mut session, &bad), rejected("invalid_invitation"));
        assert!(!session.code_expected(), "{bad}");
    }
    // Replayed into another mode, whose nonce differs, it proves nothing.
    let mut other = session();
    let join: PairMessage = serde_json::from_value(joiner.join()).unwrap();
    other.handle(&join, at(1), [0x11; 32]).unwrap();
    assert_eq!(send(&mut other, &status), rejected("invalid_invitation"));
    // And before any join there is no session.
    assert_eq!(
        send(&mut session(), &status),
        rejected("invalid_invitation")
    );
}

/// This is what stops a search for a nonce whose code equals another one.
#[test]
fn a_joiner_cannot_choose_its_nonce_after_it_saw_the_providers() {
    let (mut session, mut cheat) = (session(), joiner(b"csr"));
    let reply = send(&mut session, &cheat.join());
    cheat.switch_nonce(&reply, [6; 32]);
    assert_eq!(
        send(&mut session, &cheat.status()),
        rejected("invalid_invitation")
    );
    assert!(!session.code_expected());
}

#[test]
fn an_unacceptable_request_does_not_take_the_invitation_but_counts() {
    let mut session = session();
    assert_eq!(
        send(&mut session, &joiner(b"bad").join()),
        rejected("invalid_request")
    );
    assert!(!session.joined());
    assert_eq!(
        send(&mut session, &joiner(b"csr").join())["result"],
        "joined"
    );
    let mut session = super::tests::session();
    for _ in 0..3 {
        send(&mut session, &joiner(b"bad").join());
    }
    assert_eq!(session.end_reason(), Some(EndReason::TooManyFailures));
}

#[test]
fn it_expires_before_and_after_the_join() {
    let last = LIFE - Duration::from_millis(1);
    let (mut fresh, joiner_) = (session(), joiner(b"csr"));
    assert_eq!(
        send_at(&mut fresh, &joiner_.join(), last).unwrap()["expires_in_seconds"],
        0
    );
    let mut fresh = session();
    assert_eq!(
        send_at(&mut fresh, &joiner_.join(), LIFE).unwrap(),
        ended("expired")
    );
    let (mut session, mut joiner) = (session(), joiner(b"csr"));
    let code = opened(&mut session, &mut joiner);
    assert_eq!(session.type_code(&code, LIFE), Typed::NotExpected);
    assert_eq!(session.end_reason(), Some(EndReason::Expired));
}

#[test]
fn only_exact_messages_are_messages() {
    let join = joiner(b"csr").join();
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut changed = join.clone();
        change(&mut changed);
        assert!(
            send_at(&mut session(), &changed, at(1)).is_none(),
            "{changed}"
        );
    };
    refused(&|m| m["version"] = json!(2));
    refused(&|m| m["extra"] = json!(1));
    refused(&|m| m["command"] = json!("status"));
    refused(&|m| m["csr"] = json!("Y3Ny="));
    refused(&|m| m["mac"] = json!("AA"));
    refused(&|m| m["commitment"] = json!(format!("{}B", "A".repeat(42))));
    refused(&|m| m["invitation_id"] = json!("not base64!"));
    refused(&|m| {
        m.as_object_mut().unwrap().remove("mac");
    });
}

#[test]
fn an_enrollment_is_never_undone_and_an_end_is_final() {
    let (mut session, mut joiner) = (session(), joiner(b"csr"));
    let code = opened(&mut session, &mut joiner);
    session.type_code(&code, at(2));
    session.enrolled(issued());
    session.end(EndReason::Cancelled);
    assert_eq!(session.end_reason(), None);

    let mut session = super::tests::session();
    session.end(EndReason::Cancelled);
    session.end(EndReason::Expired);
    session.enrolled(issued());
    assert_eq!(session.end_reason(), Some(EndReason::Cancelled));
    assert_eq!(
        session.handle(
            &serde_json::from_value(super::tests::joiner(b"csr").join()).unwrap(),
            at(1),
            PROVIDER_NONCE
        ),
        Some(PairReply::Ended {
            version: 1,
            reason: EndReason::Cancelled
        })
    );
}
