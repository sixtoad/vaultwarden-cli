use super::form;
use super::login::{https_origin, Backend, LoginError, LoginSession, ARGON2_REFUSED};
use zeroize::Zeroizing;

const SECRET: &str = "synthetic-client-secret value&=+";

fn begin() -> LoginSession {
    LoginSession::begin(
        "https://vault.example.test/",
        "you@example.test",
        "user.00000000-test",
        Zeroizing::new(SECRET.to_owned()),
    )
    .map(|(session, _)| session)
    .ok()
    .unwrap()
}

fn token(kdf: u8, iterations: u32) -> Vec<u8> {
    serde_json::json!({
        "access_token": "synthetic-access", "refresh_token": "synthetic-refresh",
        "token_type": "Bearer", "expires_in": 7200,
        "Kdf": kdf, "KdfIterations": iterations,
        "Key": "2.aXY=|ZGF0YQ==|bWFj", "PrivateKey": "2.cA==|cHJpdg==|bWFj",
    })
    .to_string()
    .into_bytes()
}

fn profile(email: &str) -> Vec<u8> {
    serde_json::json!({
        "email": email, "name": "Test",
        "organizations": [
            {"id": "f00d-02", "key": "4.b3JnMg==", "name": "B"},
            {"id": "f00d-01", "key": "4.b3JnMQ==", "name": "A"},
            {"id": "f00d-03", "name": "no key: skipped"}
        ]
    })
    .to_string()
    .into_bytes()
}

fn finished() -> (LoginSession, Backend) {
    let mut session = begin();
    session.token_reply(200, &token(0, 600_000)).ok().unwrap();
    let backend = session
        .profile_reply(200, &profile("You@Example.test"))
        .unwrap();
    (session, backend)
}

#[test]
fn the_token_request_is_the_client_credentials_form() {
    let (_, exchange) = LoginSession::begin(
        "https://vault.example.test",
        "you@example.test",
        "user.x",
        Zeroizing::new(SECRET.to_owned()),
    )
    .ok()
    .unwrap();
    assert_eq!(exchange.method, "POST");
    assert_eq!(
        exchange.url,
        "https://vault.example.test/identity/connect/token"
    );
    assert_eq!(exchange.content_type, "application/x-www-form-urlencoded");
    assert!(exchange.authorization.is_empty());
    let body = String::from_utf8(exchange.body.to_vec()).unwrap();
    assert!(body.starts_with("grant_type=client_credentials&scope=api&client_id=user.x&"));
    assert!(body.contains("client_secret=synthetic-client-secret+value%26%3D%2B&"));
}

#[test]
fn the_profile_request_carries_the_bearer_and_the_backend_is_complete() {
    let mut session = begin();
    let exchange = session.token_reply(200, &token(0, 600_000)).ok().unwrap();
    assert_eq!(exchange.method, "GET");
    assert_eq!(
        exchange.url,
        "https://vault.example.test/api/accounts/profile"
    );
    assert_eq!(exchange.authorization.as_str(), "Bearer synthetic-access");
    assert!(exchange.body.is_empty());
    let backend = session
        .profile_reply(200, &profile("you@example.test"))
        .unwrap();
    assert_eq!(backend.server, "https://vault.example.test");
    assert_eq!(backend.kdf_iterations, 600_000);
    assert_eq!(backend.encrypted_key, "2.aXY=|ZGF0YQ==|bWFj");
    assert_eq!(
        backend.encrypted_private_key.as_deref(),
        Some("2.cA==|cHJpdg==|bWFj")
    );
    assert_eq!(
        backend.org_keys,
        vec![
            ("f00d-01".into(), "4.b3JnMQ==".into()),
            ("f00d-02".into(), "4.b3JnMg==".into())
        ]
    );
    let request: serde_json::Value = serde_json::from_str(&backend.request_json()).unwrap();
    assert_eq!(
        request,
        serde_json::json!({
            "server": "https://vault.example.test", "email": "you@example.test",
            "client_id": "user.00000000-test", "encrypted_key": "2.aXY=|ZGF0YQ==|bWFj",
            "kdf": "pbkdf2", "kdf_iterations": 600000,
            "encrypted_private_key": "2.cA==|cHJpdg==|bWFj",
            "org_keys": {"f00d-01": "4.b3JnMQ==", "f00d-02": "4.b3JnMg=="}
        })
    );
    // Nothing the helper's request carries is a token or the secret.
    let text = backend.request_json();
    assert!(!text.contains("synthetic-access") && !text.contains("synthetic-client"));
}

#[test]
fn argon2id_and_out_of_range_iterations_are_refused() {
    assert!(ARGON2_REFUSED.starts_with("Argon2id accounts are not supported"));
    let mut session = begin();
    assert_eq!(
        session.token_reply(200, &token(1, 3)).err(),
        Some(LoginError::Argon2)
    );
    for (kdf, iterations) in [(0, 99_999), (0, 2_000_001), (2, 600_000)] {
        let mut session = begin();
        assert_eq!(
            session.token_reply(200, &token(kdf, iterations)).err(),
            Some(LoginError::Kdf)
        );
    }
}

#[test]
fn refusals_by_status_body_and_order() {
    let mut session = begin();
    assert_eq!(
        session
            .token_reply(400, b"{\"error\":\"invalid_client\"}")
            .err(),
        Some(LoginError::Credentials)
    );
    let mut session = begin();
    assert_eq!(
        session.token_reply(500, b"{}").err(),
        Some(LoginError::Server)
    );
    let mut session = begin();
    assert_eq!(
        session.token_reply(200, b"not json").err(),
        Some(LoginError::Server)
    );
    let mut session = begin();
    assert_eq!(
        session
            .profile_reply(200, &profile("you@example.test"))
            .err(),
        Some(LoginError::State)
    );
    session.token_reply(200, &token(0, 600_000)).ok().unwrap();
    assert_eq!(
        session.token_reply(200, &token(0, 600_000)).err(),
        Some(LoginError::State)
    );
    assert_eq!(
        session
            .profile_reply(200, &profile("other@example.test"))
            .err(),
        Some(LoginError::EmailMismatch)
    );
    let mut bad_id = begin();
    bad_id.token_reply(200, &token(0, 600_000)).ok().unwrap();
    let body = serde_json::json!({"email": "you@example.test", "organizations": [{"id": "../x", "key": "4.a"}]});
    assert_eq!(
        bad_id.profile_reply(200, body.to_string().as_bytes()).err(),
        Some(LoginError::Server)
    );
}

#[test]
fn the_secret_leaves_once_and_only_after_the_login() {
    let mut session = begin();
    assert!(session.holds_secret());
    assert_eq!(session.take_secret().err(), Some(LoginError::State));
    let (mut session, _) = finished();
    assert_eq!(session.take_secret().unwrap().as_str(), SECRET);
    assert!(!session.holds_secret());
    assert_eq!(session.take_secret().err(), Some(LoginError::State));
    assert!(session.backend().is_some());
}

#[test]
fn inputs_are_checked_before_any_request() {
    for server in [
        "http://vault.test",
        "https://",
        "https://u@vault.test",
        "https://vault.test/path",
        "https://vault.test?q",
    ] {
        assert!(https_origin(server).is_none(), "{server}");
        let result = LoginSession::begin(server, "a@b", "id", Zeroizing::new("s".into()));
        assert_eq!(result.err().map(|_| ()), Some(()));
    }
    assert_eq!(
        https_origin("https://vault.test:8443/").as_deref(),
        Some("https://vault.test:8443")
    );
    for (email, id, secret) in [
        ("ab", "id", "s"),
        ("a@b", "", "s"),
        ("a@b", "id", ""),
        ("a@b", "id", "a\nb"),
    ] {
        assert!(
            LoginSession::begin("https://v.test", email, id, Zeroizing::new(secret.into()))
                .is_err()
        );
    }
}

#[test]
fn form_encoding_is_whatwg() {
    assert_eq!(
        form::encode(&[("a b", "c&d=e+f/é")]),
        b"a+b=c%26d%3De%2Bf%2F%C3%A9".to_vec()
    );
    assert_eq!(
        form::encode(&[("x", "*-._"), ("y", "")]),
        b"x=*-._&y=".to_vec()
    );
}

#[cfg(unix)]
#[test]
fn the_secret_pipe_receives_one_line_and_is_closed() {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    super::secret_pipe::write_line(fds[1], SECRET.as_bytes()).unwrap();
    let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let mut text = String::new();
    // read_to_string ends only because the write end was closed.
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, format!("{SECRET}\n"));
    assert_eq!(
        super::secret_pipe::write_line(-1, b"x"),
        Err(super::secret_pipe::PipeError::Descriptor)
    );
}
