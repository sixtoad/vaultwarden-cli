//! The client against a small provider on loopback. The real one is used by
//! `tests/pairing_provider.rs`.
use super::super::certificates::tests::{der, issued, request_for, CLIENT, SERVER};
use super::super::joiner::EndReason;
use super::super::transcript;
use super::*;
use crate::provider::approval_v2::{base64url, base64url_decode};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

const SERVER_KEY: &[u8] = include_bytes!("../../../../tests/fixtures/provider-tls/server-key.pem");
const CLIENT_KEY: &[u8] = include_bytes!("../../../../tests/companion-tls/client-key.pem");
const PROVIDER_NONCE: [u8; 32] = [9; 32];

fn invitation(pin: [u8; 32], port: u16, expires_at: u64) -> String {
    let endpoint = format!("127.0.0.1:{port}");
    let payload = [
        &pin[..],
        &[2; 16],
        &[3; 32],
        &expires_at.to_be_bytes(),
        endpoint.as_bytes(),
    ];
    format!("vwp1.{}", base64url(&payload.concat()))
}
fn pin() -> [u8; 32] {
    Sha256::digest(der(SERVER)).into()
}
fn soon() -> u64 {
    since_epoch().as_secs() + 300
}
fn client(pin: [u8; 32], port: u16) -> PairingClient {
    let invitation = invitation(pin, port, soon());
    PairingClient::new(&invitation, request_for(CLIENT))
        .ok()
        .unwrap()
}

/// Presents one certificate with whatever key, matching or not.
#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Answers one connection for each reply; `None` closes it after the request.
/// Returns the requests it could read.
fn serve(key: &'static [u8], replies: Vec<Option<Value>>) -> (u16, JoinHandle<Vec<Value>>) {
    let ((port, answers), provider) = listen(key);
    answers.send(replies).unwrap();
    (port, provider)
}
type Answers = (u16, Sender<Vec<Option<Value>>>);
fn listen(key: &'static [u8]) -> (Answers, JoinHandle<Vec<Value>>) {
    let (answers, replies) = channel::<Vec<Option<Value>>>();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let crypto = Arc::new(rustls::crypto::ring::default_provider());
    let key = PrivateKeyDer::from_pem_slice(key).unwrap();
    let key = crypto.key_provider.load_private_key(key).unwrap();
    let certified = rustls::sign::CertifiedKey::new(vec![CertificateDer::from(der(SERVER))], key);
    let config = rustls::ServerConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(certified))));
    let config = Arc::new(config);
    let thread = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for reply in replies.recv().unwrap() {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let connection = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(connection, socket);
            let Some(request) = read_request(&mut tls) else {
                continue;
            };
            requests.push(request);
            if let Some(reply) = reply {
                let body = reply.to_string();
                let head = "HTTP/1.1 200 Response\r\nContent-Type: application/json";
                let text = format!("{head}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                tls.write_all(text.as_bytes()).unwrap();
                tls.flush().unwrap();
            }
        }
        requests
    });
    ((port, answers), thread)
}
fn read_request(tls: &mut impl Read) -> Option<Value> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        tls.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))?;
    let mut body = vec![0; length.parse().ok()?];
    tls.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

/// The provider's answer to this client's join.
fn joined(client: &PairingClient) -> Value {
    let request: Value = serde_json::from_slice(&client.joiner.request()).unwrap();
    let commitment = base64url_decode(request["commitment"].as_str().unwrap()).unwrap();
    let invitation = client.joiner.invitation();
    let join = transcript::join(
        invitation,
        client.joiner.csr(),
        &commitment.try_into().unwrap(),
    );
    let full = transcript::full(&join, "Mac", &PROVIDER_NONCE);
    let mut mac = crate::provider::keyed::hmac(
        b"vaultwarden-access/pair/v1\0",
        &invitation.secret,
        &invitation.id,
        "provider",
    );
    hmac::Mac::update(&mut mac, &full);
    json!({
        "result": "joined", "version": 1, "label": "Mac",
        "provider_nonce": base64url(&PROVIDER_NONCE),
        "provider_mac": base64url(&hmac::Mac::finalize(mac).into_bytes()),
        "expires_in_seconds": 200,
    })
}
fn waiting() -> Value {
    json!({"result": "waiting", "version": 1, "expires_in_seconds": 199})
}
fn enrolled(certificate: &[u8]) -> Value {
    let issued = issued();
    json!({
        "result": "enrolled", "version": 1,
        "certificate": base64url(certificate),
        "client_ca": base64url(&issued.client_ca),
        "server_ca": base64url(&issued.server_ca),
    })
}

/// A client, and a provider that has its join's answer and then `rest`.
fn pair_with(rest: Vec<Option<Value>>) -> (PairingClient, JoinHandle<Vec<Value>>) {
    pair_from(|joined| [vec![Some(joined)], rest].concat())
}
fn pair_from(
    replies: impl FnOnce(Value) -> Vec<Option<Value>>,
) -> (PairingClient, JoinHandle<Vec<Value>>) {
    // The port is part of the proof, so the answer is made after listening.
    let ((port, answers), provider) = listen(SERVER_KEY);
    let client = client(pin(), port);
    answers.send(replies(joined(&client))).unwrap();
    (client, provider)
}

#[test]
fn it_joins_polls_verifies_and_confirms() {
    let certificate = der(CLIENT);
    let (mut client, provider) = pair_with(vec![
        Some(waiting()),
        // The reply that carries the certificate is lost once.
        None,
        Some(enrolled(&certificate)),
        Some(enrolled(&certificate)),
    ]);
    assert_eq!(client.received(), Err(PairingError::State));
    let Ok(Progress::Waiting { code, label, .. }) = client.poll() else {
        panic!("not joined");
    };
    assert_eq!((code.len(), label.as_str()), (9, "Mac"));
    let Ok(Progress::Waiting { code: again, .. }) = client.poll() else {
        panic!("not waiting");
    };
    assert_eq!(again, code);
    assert_eq!(client.poll(), Err(PairingError::Unreachable));
    assert_eq!(client.confirm(), Err(PairingError::State));
    // Final: repeated without a connection.
    for _ in 0..2 {
        assert_eq!(client.poll(), Ok(Progress::EnrolledUnconfirmed));
    }
    // Nothing to store, and nothing stored, until the owner confirmed.
    assert_eq!(client.received(), Err(PairingError::State));
    for _ in 0..2 {
        let paired = client.confirm().unwrap();
        assert_eq!(paired.certificates, issued());
        assert_eq!(paired.host, "127.0.0.1");
        assert_eq!(paired.port, client.endpoint.port);
        assert_eq!(paired.server_pin, client.joiner.invitation().pin_hex());
    }
    client.received().unwrap();
    let commands: Vec<_> = provider
        .join()
        .unwrap()
        .iter()
        .map(|request| request["command"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        commands,
        [
            "pair_join",
            "pair_status",
            "pair_status",
            "pair_status",
            "pair_received"
        ]
    );
}

#[test]
fn a_join_whose_answer_is_lost_is_sent_again_unchanged() {
    let (mut client, provider) = pair_from(|joined| vec![None, Some(joined)]);
    assert_eq!(client.poll(), Err(PairingError::Unreachable));
    assert!(matches!(client.poll(), Ok(Progress::Waiting { .. })));
    let requests = provider.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
}

#[test]
fn a_certificate_for_another_key_is_never_returned() {
    let other = include_bytes!("../../../../tests/companion-tls/other.pem");
    let (mut client, _provider) = pair_with(vec![Some(enrolled(&der(other)))]);
    client.poll().unwrap();
    assert_eq!(client.poll(), Err(PairingError::Certificate));
    assert_eq!(client.poll(), Err(PairingError::Certificate));
    assert_eq!(client.confirm(), Err(PairingError::State));
    assert_eq!(client.received(), Err(PairingError::State));
}

#[test]
fn a_server_with_another_leaf_never_sees_a_request() {
    let (port, provider) = serve(SERVER_KEY, vec![Some(waiting())]);
    let mut client = client([7; 32], port);
    assert_eq!(client.poll(), Err(PairingError::WrongServer));
    assert!(provider.join().unwrap().is_empty());
    // Somebody else's answer does not end it: the next one is asked for.
    assert!(PairingError::WrongServer.retryable());
    assert_eq!(client.poll(), Err(PairingError::Unreachable));
}

#[test]
fn a_wrong_server_ends_it_only_when_its_time_is_over() {
    let (port, provider) = serve(SERVER_KEY, vec![Some(waiting())]);
    let mut client = client([7; 32], port);
    client.gone_at = Instant::now();
    for _ in 0..2 {
        assert_eq!(client.poll(), Err(PairingError::Expired));
    }
    assert!(provider.join().unwrap().is_empty());
}

/// All that a replaced invitation's provider can reach by itself.
#[test]
fn a_provider_that_enrolls_without_a_code_gets_no_further_than_the_question() {
    let (mut client, _provider) = pair_with(vec![Some(enrolled(&der(CLIENT)))]);
    client.poll().unwrap();
    let answer = client.poll();
    assert_eq!(answer, Ok(Progress::EnrolledUnconfirmed));
    assert_eq!(client.received(), Err(PairingError::State));
}

#[test]
fn the_pinned_leaf_without_its_key_is_not_the_server() {
    let (port, provider) = serve(CLIENT_KEY, vec![Some(waiting())]);
    assert_eq!(client(pin(), port).poll(), Err(PairingError::Unreachable));
    assert!(provider.join().unwrap().is_empty());
}

#[test]
fn an_end_is_final_and_an_unreachable_provider_is_not() {
    let ended = json!({"result": "ended", "version": 1, "reason": "code_mismatch"});
    let (mut client, _provider) = pair_with(vec![Some(ended)]);
    client.poll().unwrap();
    let end = Ok(Progress::Ended(EndReason::CodeMismatch));
    assert_eq!(client.poll(), end);
    assert_eq!(client.poll(), end);

    // Nobody listens there any more.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut client = super::tests::client(pin(), port);
    for _ in 0..2 {
        assert_eq!(client.poll(), Err(PairingError::Unreachable));
    }
    // Until its time is certainly over.
    client.gone_at = Instant::now();
    assert_eq!(client.poll(), Err(PairingError::Expired));
}

/// This computer's clock may be ahead, so the provider's count of the time left
/// replaces the first guess, but it cannot keep the joiner for ever.
#[test]
fn the_provider_says_how_long_a_lost_connection_is_worth_a_retry() {
    let lost = || pair_with(vec![None]).0;
    let mut client = lost();
    client.gone_at = Instant::now();
    client.poll().unwrap();
    assert_eq!(client.poll(), Err(PairingError::Unreachable));

    let mut client = lost();
    client.gone_at_most = Instant::now();
    client.poll().unwrap();
    assert_eq!(client.poll(), Err(PairingError::Expired));
}

#[test]
fn nothing_starts_from_a_bad_or_expired_invitation() {
    let new = |text: &str| PairingClient::new(text, vec![1]).err();
    assert_eq!(new("vwe1.AA"), Some(PairingError::Invitation));
    let past = since_epoch().as_secs() - 1;
    assert_eq!(
        new(&invitation(pin(), 1, past)),
        Some(PairingError::Expired)
    );
    let clock = Some(PairingError::Clock);
    assert_eq!(new(&invitation(pin(), 1, u64::MAX)), clock);
    assert_eq!(new(&invitation(pin(), 1, soon())), None);
}
