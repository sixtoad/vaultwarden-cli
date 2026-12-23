//! The throwaway provider of the phone identity device test (phase M1, design
//! `docs/design/mobile-guided-pairing.md` §10.1). Compiled only with the
//! library's tests, so no release binary, package or public API contains it.
//!
//! It runs the provider's own code: `--setup-provider-tls` (`provider_tls`)
//! for the CAs and the server leaf, `--companion-issue-and-enroll`
//! (`issue_and_enroll`, with the strict CSR parser) for the phone's
//! certificate, and [`Companion`] (`bind`, `connection`) for the pinned mTLS
//! listener and its `session` reply. Only the plain-HTTP helper port that
//! hands the phone its parameters and carries its report is written here; in
//! the product the pairing (M3) does that.
//!
//! `scripts/phone-identity-test-{android,ios}.sh` start
//! [`phone_identity_device_server`]; the other tests here drive the same
//! server with a software key.
use super::*;
use crate::{
    access::provider::Provider,
    adapters::{
        companion_issue::issue_and_enroll,
        provider_setup::{COMPANION_CA, PROVIDER_CERT, PROVIDER_KEY},
        provider_tls::{ProviderTlsRequest, TlsScope, provider_tls},
        session::MonotonicClock,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io::ErrorKind, net::IpAddr, os::unix::fs::DirBuilderExt};

#[path = "phone_identity_device_tests.rs"]
mod checks;

/// The word the USB (loopback) test sends in place of a random token: that
/// app is built in CI and takes no per-run value. Never accepted on a LAN.
const LOOPBACK_TOKEN: &str = "usb-loopback";
const TOKEN_HEADER: &str = "x-identity-test";
const LABEL: &str = "Identity test phone";
const MAX_HELPER_BODY: usize = 65_536;
/// The server leaf's days: the certificates and keys are deleted at the end.
const LEAF_DAYS: u32 = 2;

/// What the phone does next. The server decides, so the app needs no state of
/// its own to know that it was relaunched or reinstalled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Create a key, get it certified, install it, use it.
    Identity,
    /// After the app was closed: use the stored identity again.
    Relaunch,
    /// After an uninstall and install (Android): nothing may be left.
    Reinstall,
    Done,
}
impl Phase {
    const fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Relaunch => "relaunch",
            Self::Reinstall => "reinstall",
            Self::Done => "done",
        }
    }
}

struct Settings {
    /// An existing private directory; every file goes there.
    control: PathBuf,
    address: IpAddr,
    provider_port: u16,
    helper_port: u16,
    token: String,
    /// Android checks an uninstall; iOS keeps Keychain items by design (M3).
    reinstall: bool,
    /// Lines are appended here as well as printed.
    results: Option<PathBuf>,
}

#[derive(Default)]
struct Progress {
    index: usize,
    /// The certificate issued last.
    issued: Option<String>,
    /// It authenticated to the provider listener in this phase.
    authenticated: bool,
}

struct DeviceServer {
    settings: Settings,
    phases: Vec<Phase>,
    state: PathBuf,
    openssl: PathBuf,
    parameters: serde_json::Value,
    service: Companion,
    app: ProviderApplication,
    helper: TcpListener,
    progress: Arc<Mutex<Progress>>,
}

/// The provider application behind the listener: locked, with no secret.
struct NoVault;
impl crate::access::ports::ProviderSession for NoVault {
    fn probe_compatibility(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
    fn unlock(&mut self, _: SensitiveString) -> Result<Duration, SessionError> {
        Err(SessionError::BackendUnavailable)
    }
    fn clear(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
}
impl crate::access::ports::SecretBackend for NoVault {
    fn eligible(
        &mut self,
        _: &crate::access::ports::CredentialBinding<'_>,
    ) -> Result<bool, SessionError> {
        Ok(false)
    }
    fn resolve(
        &mut self,
        _: &crate::access::ports::CredentialBinding<'_>,
    ) -> Result<Vec<SensitiveString>, SessionError> {
        Err(SessionError::BackendUnavailable)
    }
}

/// The native provider reads its installed account mapping when it opens its
/// state. Nothing is installed here: this account, on this thread only, as
/// the native tests do.
#[cfg(target_os = "macos")]
fn synthetic_accounts(control: &Path) {
    use crate::adapters::native::identity::{Identities, TEST_IDENTITIES};
    TEST_IDENTITIES.with(|accounts| {
        *accounts.borrow_mut() = Some(Identities {
            provider_uid: unsafe { libc::geteuid() },
            provider_uuid: "synthetic-provider".into(),
            operator_uid: 42001,
            operator_uuid: "synthetic-operator".into(),
            human_gid: 20,
            agent_gid: 1,
            human_socket_dir: control.join("human"),
            ssh_runtime_dir: control.into(),
        });
    });
}

fn say(results: Option<&Path>, line: &str) {
    println!("{line}");
    if let Some(path) = results {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("the results file exists");
        writeln!(file, "{line}").expect("write the results file");
    }
}

/// Printable text only, bounded: a TLS error's own words.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| (' '..='~').contains(c))
        .take(160)
        .collect()
}

impl DeviceServer {
    fn start(settings: Settings, openssl: PathBuf) -> Result<Self, String> {
        identity::private_directory(&settings.control)
            .map_err(|_error| "the control directory is not private".to_owned())?;
        let loopback = settings.address.is_loopback();
        if !loopback && (settings.token == LOOPBACK_TOKEN || settings.token.len() < 32) {
            return Err("a LAN run needs a random token".into());
        }
        let directory = |name: &str| {
            let path = settings.control.join(name);
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map(|()| path)
                .map_err(|_error| format!("{name} exists already in the control directory"))
        };
        let state = directory("state")?;
        let tls = provider_tls(&ProviderTlsRequest {
            state_root: state.clone(),
            openssl: openssl.clone(),
            scope: if loopback {
                TlsScope::Loopback
            } else {
                TlsScope::Companion
            },
            server_ips: vec![settings.address],
            server_dns: vec![],
            days: LEAF_DAYS,
            replace: false,
        })
        .map_err(|error| error.to_string())?;
        let busy =
            |port: u16| format!("cannot listen on port {port} (in use, or not this Mac's address)");
        let helper = TcpListener::bind((settings.address, settings.helper_port))
            .map_err(|_error| busy(settings.helper_port))?;
        helper
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let mut service = Companion::bind(
            SocketAddr::new(settings.address, settings.provider_port),
            &state.join(PROVIDER_CERT),
            &state.join(PROVIDER_KEY),
            &state.join(COMPANION_CA),
            &state.join(identity::STORE_FILE),
        )
        .map_err(|_error| busy(settings.provider_port))?;
        // The application keeps its own directory: issuing a certificate needs
        // the provider state unlocked, as with a stopped provider.
        let application = settings.control.join("application");
        #[cfg(target_os = "macos")]
        synthetic_accounts(&settings.control);
        let app = ProviderApplication::new(
            Provider::start(&application).map_err(|error| error.to_string())?,
            Box::new(NoVault),
            Box::<MonotonicClock>::default(),
        )
        .map_err(|error| error.to_string())?;
        let progress = Arc::new(Mutex::new(Progress::default()));
        service.peer_observer = Some(Self::observer(
            progress.clone(),
            settings.results.clone(),
            state.join(identity::STORE_FILE),
        ));
        let endpoint = service
            .listener
            .local_addr()
            .map_err(|error| error.to_string())?;
        let mut phases = vec![Phase::Identity, Phase::Relaunch];
        if settings.reinstall {
            phases.push(Phase::Reinstall);
        }
        phases.push(Phase::Done);
        let server = Self {
            phases,
            state,
            openssl,
            parameters: serde_json::json!({
                "version": 1,
                "endpoint": format!("https://{endpoint}"),
                "pin": tls.server_leaf_sha256,
                "ca": STANDARD.encode(&tls.server_ca_der),
            }),
            service,
            app,
            helper,
            progress,
            settings,
        };
        server.publish_phase();
        Ok(server)
    }

    /// Prints who authenticated, from the listener's own view of the handshake.
    fn observer(
        progress: Arc<Mutex<Progress>>,
        results: Option<PathBuf>,
        registry: PathBuf,
    ) -> PeerObserver {
        Box::new(move |peer| {
            let line = match peer {
                Ok(fingerprint) => {
                    let enrolled = identity::enrolled(&registry)
                        .is_ok_and(|all| all.iter().any(|one| one.fingerprint == fingerprint));
                    let mut progress = progress.lock().unwrap();
                    let current = progress.issued.as_deref() == Some(fingerprint);
                    progress.authenticated |= enrolled && current;
                    format!(
                        "server: client certificate authenticated: {fingerprint} ({})",
                        match (enrolled, current) {
                            (true, true) => "the one issued to this phone",
                            (true, false) => "issued earlier in this run",
                            (false, _) => "NOT enrolled",
                        }
                    )
                }
                Err(error) => format!(
                    "server: TLS handshake refused or ended: {}",
                    printable(&error.to_string())
                ),
            };
            say(results.as_deref(), &line);
        })
    }

    fn phase(&self) -> Phase {
        self.phases[self.progress.lock().unwrap().index]
    }

    /// The scripts wait for this file to change (written whole, then renamed).
    fn publish_phase(&self) {
        let next = self.settings.control.join("phase.new");
        std::fs::write(&next, self.phase().name()).expect("write the phase file");
        std::fs::rename(&next, self.settings.control.join("phase")).expect("publish the phase");
    }

    /// Serves until the last phase passed, `stop` says so, or a file named
    /// `stop` (or the removal of the control directory) ends the run.
    fn run(&self, stop: &AtomicBool) {
        std::thread::scope(|scope| {
            while !stop.load(Ordering::Acquire)
                && self.phase() != Phase::Done
                && self.settings.control.is_dir()
                && !self.settings.control.join("stop").exists()
            {
                let mut idle = true;
                if let Ok((socket, _)) = self.service.listener.accept() {
                    idle = false;
                    scope.spawn(move || self.service.connection(socket, &self.app, stop));
                }
                if let Ok((socket, _)) = self.helper.accept() {
                    idle = false;
                    scope.spawn(move || self.helper_connection(socket));
                }
                if idle {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let _ignored = self.app.shutdown();
    }

    fn helper_connection(&self, socket: TcpStream) {
        // An accepted socket inherits the listener's non-blocking mode on macOS.
        if socket.set_nonblocking(false).is_err() {
            return;
        }
        let mut stream = DeadlineStream {
            stream: socket,
            deadline: Instant::now() + Duration::from_secs(20),
        };
        let (status, body) = match read_helper(&mut stream, &self.settings.token) {
            Ok((route, body)) => match self.helper_reply(&route, &body) {
                Ok(value) => (200, value),
                Err(code) => (400, serde_json::json!({"error": code})),
            },
            Err(code) => (403, serde_json::json!({"error": code})),
        };
        let body = body.to_string();
        let _ignored = stream.write_all(
            format!(
                "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
    }

    fn helper_reply(&self, route: &str, body: &[u8]) -> Result<serde_json::Value, &'static str> {
        match route {
            "GET /v1/parameters" => {
                let mut parameters = self.parameters.clone();
                parameters["next"] = self.phase().name().into();
                Ok(parameters)
            }
            "POST /v1/issue" => self.issue(body),
            "POST /v1/report" => self.report(body),
            _ => Err("unknown_route"),
        }
    }

    fn issue(&self, body: &[u8]) -> Result<serde_json::Value, &'static str> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Issue {
            csr: String,
        }
        let issue: Issue = serde_json::from_slice(body).map_err(|_error| "bad_request")?;
        let csr = STANDARD.decode(issue.csr).map_err(|_error| "bad_request")?;
        // One certificate at a time: the issue holds the stopped-provider lock.
        let mut progress = self.progress.lock().unwrap();
        if self.phases[progress.index] != Phase::Identity {
            return Err("wrong_phase");
        }
        let issued =
            issue_and_enroll(&self.state, &self.openssl, &csr, LABEL).map_err(|error| {
                let line = format!("server: certificate request refused: {error}");
                say(self.settings.results.as_deref(), &line);
                "issue_refused"
            })?;
        say(
            self.settings.results.as_deref(),
            &format!(
                "server: certificate issued by the provider code: {}",
                issued.fingerprint_sha256
            ),
        );
        progress.issued = Some(issued.fingerprint_sha256);
        progress.authenticated = false;
        Ok(serde_json::json!({"certificate": STANDARD.encode(issued.certificate_der)}))
    }

    /// The phone's result for the current phase. The phase passes only if this
    /// server also saw the issued certificate authenticate during it.
    fn report(&self, body: &[u8]) -> Result<serde_json::Value, &'static str> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Report {
            phase: String,
            steps: Vec<Step>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Step {
            step: String,
            outcome: Outcome,
            code: String,
        }
        #[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
        #[serde(rename_all = "lowercase")]
        enum Outcome {
            Pass,
            Fail,
            Note,
        }
        let word = |text: &str| {
            text.len() <= 64
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        };
        let report: Report = serde_json::from_slice(body).map_err(|_error| "bad_request")?;
        if report.steps.is_empty()
            || report.steps.len() > 32
            || !report
                .steps
                .iter()
                .all(|s| !s.step.is_empty() && word(&s.step) && word(&s.code))
        {
            return Err("bad_request");
        }
        let mut progress = self.progress.lock().unwrap();
        let phase = self.phases[progress.index];
        if phase == Phase::Done || report.phase != phase.name() {
            return Err("wrong_phase");
        }
        let results = self.settings.results.as_deref();
        for step in &report.steps {
            let outcome = match step.outcome {
                Outcome::Pass => "PASS",
                Outcome::Fail => "FAIL",
                Outcome::Note => "NOTE",
            };
            let line = format!(
                "phone: {}: {outcome} {} {}",
                phase.name(),
                step.step,
                step.code
            );
            say(results, line.trim_end());
        }
        let phone = report.steps.iter().all(|s| s.outcome != Outcome::Fail);
        let seen = progress.authenticated || phase == Phase::Reinstall;
        if !seen {
            say(
                results,
                "server: the issued certificate did not authenticate in this phase",
            );
        }
        let passed = phone && seen;
        say(
            results,
            &format!(
                "phase {}: {}",
                phase.name(),
                if passed { "PASSED" } else { "FAILED" }
            ),
        );
        if passed {
            progress.index += 1;
            progress.authenticated = false;
        }
        drop(progress);
        self.publish_phase();
        Ok(serde_json::json!({"passed": passed, "next": self.phase().name()}))
    }
}

/// One small HTTP/1.1 request: (method and path, body). The token header is
/// checked before anything else is used.
fn read_helper(stream: &mut impl Read, token: &str) -> Result<(String, Vec<u8>), &'static str> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if header.len() >= 8192 || stream.read_exact(&mut byte).is_err() {
            return Err("bad_request");
        }
        header.push(byte[0]);
    }
    let header = String::from_utf8(header).map_err(|_error| "bad_request")?;
    let mut lines = header.split("\r\n");
    let route = lines
        .next()
        .and_then(|line| line.strip_suffix(" HTTP/1.1"))
        .ok_or("bad_request")?
        .to_owned();
    let headers: HashMap<String, &str> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim()))
        .collect();
    if headers.get(TOKEN_HEADER) != Some(&token) {
        return Err("wrong_token");
    }
    let length = headers
        .get("content-length")
        .map_or(Ok(0), |value| value.parse::<usize>())
        .map_err(|_error| "bad_request")?;
    if length > MAX_HELPER_BODY || headers.contains_key("transfer-encoding") {
        return Err("bad_request");
    }
    let mut body = vec![0; length];
    match stream.read_exact(&mut body) {
        Ok(()) => Ok((route, body)),
        Err(error) if error.kind() == ErrorKind::TimedOut => Err("timeout"),
        Err(_) => Err("bad_request"),
    }
}

/// Run by the device test scripts only, which set every value, own the
/// control directory and delete it afterwards.
#[test]
#[ignore = "the phone identity device test's server: run scripts/phone-identity-test-android.sh or -ios.sh"]
fn phone_identity_device_server() {
    assert!(
        std::env::var_os("CI").is_none() && std::env::var_os("GITHUB_ACTIONS").is_none(),
        "a device test never runs in CI"
    );
    let setting = |name: &str| {
        std::env::var(format!("VW_IDENTITY_TEST_{name}"))
            .unwrap_or_else(|_| panic!("missing setting VW_IDENTITY_TEST_{name}"))
    };
    let results = PathBuf::from(setting("RESULTS"));
    let settings = Settings {
        control: PathBuf::from(setting("CONTROL")),
        address: setting("ADDRESS").parse().expect("an IP address"),
        provider_port: setting("PROVIDER_PORT").parse().expect("a port"),
        helper_port: setting("HELPER_PORT").parse().expect("a port"),
        token: setting("TOKEN"),
        reinstall: setting("PLATFORM") == "android",
        results: Some(results.clone()),
    };
    let openssl = PathBuf::from(crate::adapters::provider_setup::SYSTEM_OPENSSL);
    let server = match DeviceServer::start(settings, openssl) {
        Ok(server) => server,
        Err(error) => {
            say(Some(&results), &format!("server: cannot start: {error}"));
            panic!("cannot start");
        }
    };
    println!("server: ready");
    let stop = Arc::new(AtomicBool::new(false));
    // A forgotten run ends by itself.
    let (timer, limit) = (stop.clone(), Instant::now() + Duration::from_secs(3600));
    std::thread::spawn(move || {
        while Instant::now() < limit {
            std::thread::sleep(Duration::from_secs(1));
        }
        timer.store(true, Ordering::Release);
    });
    server.run(&stop);
    assert_eq!(
        server.phase(),
        Phase::Done,
        "the device test did not finish"
    );
}
