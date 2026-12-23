//! The device test's server, driven without a phone: a software P-256 key
//! takes the phone's place through the same issue and mTLS exchange.
use super::*;
use crate::adapters::{
    csr::tests::P256Request,
    provider_tls::tests::{openssl, state_root},
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const COMMIT: &str = "00112233445566778899aabbccddeeff00112233";
const SESSION: &str = r#"{"version":1,"command":"session"}"#;

/// The openssl children of an issue briefly carry this binary's name, which the
/// native process listing test must not see.
#[cfg(target_os = "macos")]
fn alone() -> std::sync::MutexGuard<'static, ()> {
    crate::adapters::native::mutation_tests::SELF_COPY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
struct Running {
    _dir: tempfile::TempDir,
    server: Arc<DeviceServer>,
    stop: Arc<AtomicBool>,
    task: Option<std::thread::JoinHandle<()>>,
}
impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            let _ignored = task.join();
        }
    }
}

fn settings(control: PathBuf, reinstall: bool) -> Settings {
    Settings {
        control,
        address: "127.0.0.1".parse().unwrap(),
        provider_port: 0,
        helper_port: 0,
        token: TOKEN.into(),
        commit: COMMIT.into(),
        reinstall,
        results: None,
    }
}

fn running(reinstall: bool) -> Option<Running> {
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return None;
    };
    let (dir, control) = state_root();
    let server = Arc::new(DeviceServer::start(settings(control, reinstall), openssl).unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let task = {
        let (server, stop) = (server.clone(), stop.clone());
        std::thread::spawn(move || server.run(&stop))
    };
    Some(Running {
        _dir: dir,
        server,
        stop,
        task: Some(task),
    })
}

/// A phone stand-in: its key, and the certificate once it has one.
struct Phone {
    pkcs8: Vec<u8>,
    certificate: Option<Vec<u8>>,
}
impl Phone {
    fn new() -> Self {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        Self {
            pkcs8: pkcs8.as_ref().to_vec(),
            certificate: None,
        }
    }
    fn csr(&self) -> Vec<u8> {
        P256Request::from_pkcs8(&self.pkcs8).der()
    }
}

impl Running {
    fn helper(
        &self,
        route: &str,
        token: &str,
        body: &serde_json::Value,
    ) -> (u16, serde_json::Value) {
        self.helper_from(COMMIT, route, token, body)
    }
    fn helper_from(
        &self,
        commit: &str,
        route: &str,
        token: &str,
        body: &serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let body = if route.starts_with("GET") {
            String::new()
        } else {
            body.to_string()
        };
        let mut socket = TcpStream::connect(self.server.helper.local_addr().unwrap()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        socket
            .write_all(
                format!(
                    "{route} HTTP/1.1\r\nHost: test\r\nX-Identity-Test: {token}\r\n\
                     X-Identity-Test-Commit: {commit}\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        let (head, body) = reply.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }
    fn parameters(&self) -> serde_json::Value {
        let (status, value) = self.helper("GET /v1/parameters", TOKEN, &serde_json::Value::Null);
        assert_eq!(status, 200);
        value
    }
    fn certify(&self, phone: &mut Phone) {
        let body = serde_json::json!({"csr": STANDARD.encode(phone.csr())});
        let (status, value) = self.helper("POST /v1/issue", TOKEN, &body);
        assert_eq!(status, 200, "{value}");
        phone.certificate = Some(
            STANDARD
                .decode(value["certificate"].as_str().unwrap())
                .unwrap(),
        );
    }
    fn report(&self, phase: &str, outcome: &str) -> (u16, serde_json::Value) {
        self.helper(
            "POST /v1/report",
            TOKEN,
            &serde_json::json!({"phase": phase, "steps": [
                {"step": "exchange", "outcome": outcome, "code": ""}]}),
        )
    }
    /// One exchange as the phone's transport makes it: only the given CA is
    /// trusted and the leaf must be the pinned one. The whole HTTP reply, or
    /// empty when the provider ended the connection.
    fn exchange(&self, identity: Option<(&[u8], &[u8])>) -> String {
        let parameters = self.parameters();
        let mut roots = rustls::RootCertStore::empty();
        let ca = STANDARD.decode(parameters["ca"].as_str().unwrap()).unwrap();
        roots.add(CertificateDer::from(ca)).unwrap();
        let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
        let config = match identity {
            // Unchecked, so a certificate can be sent with another key.
            Some((certificate, pkcs8)) => {
                let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
                let certified = rustls::sign::CertifiedKey::new(
                    vec![CertificateDer::from(certificate.to_vec())],
                    rustls::crypto::ring::sign::any_supported_type(&key).unwrap(),
                );
                builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                    certified,
                )))
            }
            None => builder.with_no_client_auth(),
        };
        let authority = parameters["endpoint"]
            .as_str()
            .unwrap()
            .strip_prefix("https://")
            .unwrap()
            .to_owned();
        let socket = TcpStream::connect(&authority).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let connection = rustls::ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("127.0.0.1").unwrap(),
        )
        .unwrap();
        let mut stream = rustls::StreamOwned::new(connection, socket);
        let mut reply = String::new();
        if stream
            .write_all(
                format!(
                    "POST /v1/companion HTTP/1.1\r\nHost: {authority}\r\n\
                     Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{SESSION}",
                    SESSION.len()
                )
                .as_bytes(),
            )
            .is_ok()
        {
            let _ignored = stream.read_to_string(&mut reply);
        }
        if let Some(leaf) = stream.conn.peer_certificates().and_then(|all| all.first()) {
            assert_eq!(identity::fingerprint(leaf), parameters["pin"]);
        }
        reply
    }
    fn exchange_as(&self, phone: &Phone) -> String {
        self.exchange(Some((phone.certificate.as_ref().unwrap(), &phone.pkcs8)))
    }
    /// A file the server wrote for the scripts.
    fn control(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.server.settings.control.join(name)).ok()
    }
    fn authenticated(&self) -> bool {
        self.server.progress.lock().unwrap().authenticated
    }
}

#[test]
fn a_software_key_completes_every_phase_with_one_certificate() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let Some(run) = running(true) else { return };
    assert_eq!(run.parameters()["next"], "identity");
    let mut phone = Phone::new();
    run.certify(&mut phone);
    for (phase, next) in [("identity", "relaunch"), ("relaunch", "reinstall")] {
        // The phone's word alone does not pass a phase.
        assert_eq!(run.report(phase, "pass").1["passed"], false);
        assert!(run.control("failed").unwrap().ends_with(phase));
        let reply = run.exchange_as(&phone);
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(reply.contains(r#""state":"locked""#), "{reply}");
        assert!(run.authenticated());
        // Nor does the server's, when the phone saw a failure.
        assert_eq!(run.report(phase, "fail").1["passed"], false);
        let (status, value) = run.report(phase, "pass");
        assert_eq!((status, &value["passed"]), (200, &true.into()));
        assert_eq!(value["next"], next);
        assert_eq!(run.control("phase").unwrap(), next);
        // The failed attempts of a phase that then passed are no answer.
        assert_eq!(run.control("failed"), None);
    }
    // The registry holds exactly the issued leaf, enrolled by the provider code.
    let enrolled = identity::list(&run.server.state).unwrap();
    assert_eq!(enrolled.len(), 1);
    assert_eq!(
        enrolled[0].fingerprint,
        identity::fingerprint(phone.certificate.as_ref().unwrap())
    );
    let (_, value) = run.report("reinstall", "pass");
    assert_eq!(value["next"], "done");
}

#[test]
fn a_missing_foreign_mismatched_or_revoked_client_certificate_is_refused() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let Some(run) = running(false) else { return };
    let mut phone = Phone::new();
    run.certify(&mut phone);
    // No certificate at all.
    assert!(!run.exchange(None).contains("HTTP/1.1 200"));
    // The issued certificate with another key.
    let certificate = phone.certificate.clone().unwrap();
    assert!(
        !run.exchange(Some((&certificate, &Phone::new().pkcs8)))
            .contains("HTTP/1.1 200")
    );
    // A certificate from another provider's companion CA.
    let other = running(false).unwrap();
    let mut foreign = Phone::new();
    other.certify(&mut foreign);
    assert!(other.exchange_as(&foreign).starts_with("HTTP/1.1 200"));
    assert!(!run.exchange_as(&foreign).contains("HTTP/1.1 200"));
    assert!(!run.authenticated());
    // This CA's certificate after its enrollment is revoked: 403, no session.
    identity::revoke(&run.server.state, &identity::fingerprint(&certificate)).unwrap();
    let reply = run.exchange_as(&phone);
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(!run.authenticated());
    assert_eq!(run.report("identity", "pass").1["passed"], false);
}

#[test]
fn the_helper_port_checks_the_token_the_phase_and_every_field() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let Some(run) = running(false) else { return };
    let nothing = serde_json::Value::Null;
    for token in ["", LOOPBACK_TOKEN, "0123456789abcdef0123456789abcdee"] {
        let (status, value) = run.helper("GET /v1/parameters", token, &nothing);
        assert_eq!((status, &value["error"]), (403, &"wrong_token".into()));
        assert!(value.get("pin").is_none());
    }
    let refused = |route: &str, body: serde_json::Value, code: &str| {
        let (status, value) = run.helper(route, TOKEN, &body);
        assert_eq!((status, &value["error"]), (400, &code.into()), "{body}");
    };
    refused("GET /", nothing.clone(), "unknown_route");
    refused("POST /v1/issue", nothing.clone(), "bad_request");
    let mut tampered = Phone::new().csr();
    *tampered.last_mut().unwrap() ^= 1;
    refused(
        "POST /v1/issue",
        serde_json::json!({"csr": STANDARD.encode(tampered)}),
        "issue_refused",
    );
    let step = |step: &str, code: &str| {
        serde_json::json!({"phase": "identity",
            "steps": [{"step": step, "outcome": "pass", "code": code}]})
    };
    refused("POST /v1/report", step("", ""), "bad_request");
    refused("POST /v1/report", step("a b", ""), "bad_request");
    refused("POST /v1/report", step("a", "\u{1b}[2J"), "bad_request");
    refused("POST /v1/report", step("a", &"x".repeat(65)), "bad_request");
    refused(
        "POST /v1/report",
        serde_json::json!({"phase": "identity", "steps": []}),
        "bad_request",
    );
    assert_eq!(run.report("relaunch", "pass").1["error"], "wrong_phase");
    // Issuing is for the first phase only.
    let mut phone = Phone::new();
    run.certify(&mut phone);
    run.exchange_as(&phone);
    assert_eq!(run.report("identity", "pass").1["next"], "relaunch");
    refused(
        "POST /v1/issue",
        serde_json::json!({"csr": STANDARD.encode(phone.csr())}),
        "wrong_phase",
    );
}

#[test]
fn a_lan_address_needs_a_random_token_and_a_private_address() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    for (address, token) in [
        ("192.168.1.10", LOOPBACK_TOKEN),
        ("192.168.1.10", "short"),
        // `provider_tls` itself refuses a public address.
        ("203.0.113.7", TOKEN),
    ] {
        let (_dir, control) = state_root();
        let settings = Settings {
            address: address.parse().unwrap(),
            token: token.into(),
            ..settings(control, false)
        };
        assert!(DeviceServer::start(settings, openssl.clone()).is_err());
    }
}

#[test]
fn an_iphone_run_ends_with_the_apps_own_cleanup() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let Some(run) = running(false) else { return };
    let mut phone = Phone::new();
    run.certify(&mut phone);
    for (phase, next) in [("identity", "relaunch"), ("relaunch", "cleanup")] {
        run.exchange_as(&phone);
        assert_eq!(run.report(phase, "pass").1["next"], next);
    }
    assert_eq!(run.report("cleanup", "note").1["next"], "done");
}

#[test]
fn an_app_from_another_commit_gets_nothing_and_the_script_is_told() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let nothing = serde_json::Value::Null;
    let other = "ffffffffffffffffffffffffffffffffffffffff";
    for (commit, shown) in [(other, other), ("", "unknown"), ("\u{7}x", "unknown")] {
        let Some(run) = running(true) else { return };
        for route in ["GET /v1/parameters", "POST /v1/issue", "POST /v1/report"] {
            let (status, value) = run.helper_from(commit, route, TOKEN, &nothing);
            assert_eq!((status, &value["error"]), (403, &"wrong_commit".into()));
        }
        assert_eq!(run.control("wrong_commit").unwrap(), shown);
        assert_eq!(run.control("contact"), None);
    }
    let Some(run) = running(true) else { return };
    // A request without the token is no contact.
    run.helper("GET /v1/parameters", "", &nothing);
    assert_eq!(run.control("contact"), None);
    run.parameters();
    assert_eq!(run.control("contact").unwrap(), COMMIT);
}

#[test]
fn the_script_gets_the_identity_the_phone_must_see() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let Some(run) = running(false) else { return };
    let parameters = run.parameters();
    let ca = STANDARD.decode(parameters["ca"].as_str().unwrap()).unwrap();
    assert_eq!(run.control("endpoint").unwrap(), parameters["endpoint"]);
    assert_eq!(run.control("pin").unwrap(), parameters["pin"]);
    assert_eq!(
        run.control("ca_sha256").unwrap(),
        identity::fingerprint(&ca)
    );
}

#[test]
fn refusal_lines_are_limited_and_a_lost_results_file_is_survived() {
    // No such directory: nothing can be written, and nothing panics.
    say(Some(Path::new("/nonexistent/results")), "line");

    let (_dir, control) = state_root();
    let results = control.join("results");
    std::fs::write(&results, "").unwrap();
    let observe = DeviceServer::observer(
        Arc::default(),
        Some(results.clone()),
        control.join("no-registry"),
    );
    for _ in 0..100 {
        observe(Err(&std::io::Error::other("refused")));
    }
    let lines = std::fs::read_to_string(&results).unwrap();
    assert_eq!(lines.lines().count(), MAX_REFUSAL_LINES + 1);
}

#[test]
fn a_ninth_connection_is_dropped_on_either_port() {
    #[cfg(target_os = "macos")]
    let _alone = alone();
    let Some(run) = running(false) else { return };
    for listener in [&run.server.helper, &run.server.service.listener] {
        let address = listener.local_addr().unwrap();
        let idle: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect(address).unwrap())
            .collect();
        let mut ninth = TcpStream::connect(address).unwrap();
        ninth
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert!(matches!(ninth.read(&mut [0]), Ok(0)));
        drop(idle);
    }
    // The places come back.
    let address = run.server.helper.local_addr().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        let mut socket = TcpStream::connect(address).unwrap();
        let _ignored = socket.write_all(b"GET / HTTP/1.1\r\n\r\n");
        let mut reply = String::new();
        if socket.read_to_string(&mut reply).is_ok() && reply.contains("wrong_token") {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the helper port did not recover");
}

#[test]
fn the_build_does_not_use_up_the_phones_hour() {
    let minutes = |n: u64| Duration::from_secs(n * 60);
    assert!(!expired(minutes(180), None));
    assert!(!expired(minutes(180), Some(minutes(59))));
    assert!(expired(minutes(61), Some(minutes(60))));
    assert!(expired(minutes(240), None));
}
