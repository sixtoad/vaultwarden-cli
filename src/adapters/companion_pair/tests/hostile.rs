//! Clients that do not follow the protocol. None of them stops the pairing.
use super::*;
use std::io::{Read, Write};

fn refused(response: &str) {
    assert!(response.starts_with("HTTP/1.1 400 "), "{response:?}");
    assert!(response.ends_with(r#"{"version":1,"error":"invalid_request"}"#));
}

fn completes(running: Running) {
    let (joiner, code) = running.until_code();
    running.type_line(&code);
    assert_eq!(running.event()["event"], "enrolled");
    running.client.ok(&joiner.received());
    assert_eq!(running.event()["delivery"], "confirmed");
    running.finish().unwrap();
}

#[test]
fn malformed_and_oversized_requests_are_refused_alike() {
    let provider = provider();
    let running = start(&provider, provider.request(), LIMITS);
    let client = &running.client;
    let join = running.joiner().join().to_string();
    for body in [
        "".to_owned(),
        "{}".into(),
        "[1]".into(),
        "nonsense".into(),
        r#"{"version":1,"command":"status"}"#.into(),
        join.replacen('{', r#"{"command":"pair_status","#, 1),
        join.replacen('{', r#"{"extra":1,"#, 1),
        format!("{join} {join}"),
    ] {
        refused(&client.raw(raw_post(&body).as_bytes()));
    }
    for request in [
        "GET /v1/companion HTTP/1.1\r\n\r\n".to_owned(),
        raw_post(&join).replace("/v1/companion", "/v1/other"),
        raw_post(&join).replace("application/json", "text/plain"),
        // Too long, by its own account and by its header.
        "POST /v1/companion HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 16385\r\n\r\n".into(),
        format!("POST /v1/companion HTTP/1.1\r\nX: {}\r\n\r\n", "x".repeat(8192)),
        // A second request behind the first.
        format!("{}{}", raw_post(&join), raw_post(&join)),
    ] {
        refused(&client.raw(request.as_bytes()));
    }
    completes(running);
}

#[test]
fn plain_text_and_garbage_are_no_handshake() {
    let provider = provider();
    let running = start(&provider, provider.request(), LIMITS);
    for bytes in [&b"GET / HTTP/1.1\r\n\r\n"[..], &[0xff; 64], b""] {
        let mut socket = running.client.tcp();
        socket.write_all(bytes).unwrap();
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        let _ignored = socket.read_to_end(&mut answer);
        assert!(!answer.starts_with(b"HTTP"));
    }
    completes(running);
}

#[test]
fn silent_clients_hold_eight_places_for_their_deadline_only() {
    let provider = provider();
    let running = start(&provider, provider.request(), LIMITS);
    let silent: Vec<_> = (0..8).map(|_| running.client.tcp()).collect();
    // A ninth is closed without an answer.
    // At once: long before the deadline that ends the others.
    let mut ninth = running.client.tcp();
    let soon = Some(Duration::from_secs(2));
    ninth.set_read_timeout(soon).unwrap();
    match ninth.read(&mut [0; 1]) {
        Ok(read) => assert_eq!(read, 0),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
    // The eight are cut off by the server, not by this test.
    for mut socket in silent {
        assert!(matches!(socket.read(&mut [0; 1]), Ok(0) | Err(_)));
    }
    completes(running);
}

#[test]
fn a_slow_request_ends_at_the_deadline_and_blocks_nobody() {
    let provider = provider();
    let running = start(&provider, provider.request(), LIMITS);
    let mut slow = running.client.tls();
    slow.write_all(b"POST /v1/companion HTTP/1.1\r\n").unwrap();
    slow.flush().unwrap();
    // It is served beside the slow one.
    let joiner = running.joiner();
    assert_eq!(running.client.ok(&joiner.join())["result"], "joined");
    let mut answer = String::new();
    let _ignored = slow.read_to_string(&mut answer);
    refused(&answer);
    running.stop.store(true, Ordering::Release);
    running.not_paired(EndReason::Cancelled);
}

#[test]
fn a_wrong_secret_three_times_ends_the_mode() {
    let provider = provider();
    let before = provider.files();
    let running = start(&provider, provider.request(), LIMITS);
    let mut wrong = running.joiner();
    wrong.invitation.secret[0] ^= 1;
    for _ in 0..3 {
        let reply = running.client.ok(&wrong.join());
        assert_eq!(reply["reason"], "invalid_invitation");
    }
    running.not_paired(EndReason::TooManyFailures);
    assert_eq!(provider.files(), before);
}

#[test]
fn messages_of_an_earlier_invitation_mean_nothing_to_the_next() {
    let provider = provider();
    let running = start(&provider, provider.request(), LIMITS);
    let (joiner, _code) = running.until_code();
    let old = [joiner.join(), joiner.status(), joiner.received()];
    running.stop.store(true, Ordering::Release);
    running.not_paired(EndReason::Cancelled);

    let running = start(&provider, provider.request(), LIMITS);
    for message in old {
        assert_eq!(running.client.ok(&message)["reason"], "invalid_invitation");
    }
    completes(running);
}
