#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
use clap::Parser;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
use std::{
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
use vaultwarden_cli::{
    access::{application::ProviderApplication, provider::Provider},
    adapters::{
        companion::Companion,
        companion_identity,
        human_socket::HumanSocket,
        loopback_ui::LoopbackUi,
        platform_execution::{ExecutionWorker, PlatformProcessSupervisor},
        provider_tls::TlsScope,
        session::{MonotonicClock, clear_persisted_session},
        unix_socket::AgentSocket,
        vaultwarden::VaultwardenBackend,
    },
};

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[derive(Debug, Parser)]
#[command(name = "vaultwarden-accessd")]
#[command(group(clap::ArgGroup::new("human_transport").args(["ui_tls_cert", "companion_listen"])))]
#[command(group(clap::ArgGroup::new("label_mode").args(["companion_enroll_cert", "companion_issue_and_enroll", "companion_pair"])))]
struct Args {
    /// Provider-owned directory for lifecycle state.
    #[arg(long, env = "VAULTWARDEN_ACCESS_STATE_ROOT")]
    state_root: PathBuf,
    /// Preprovisioned provider-owned 0750 directory for the agent socket.
    #[arg(long, requires_all = ["agent_socket_gid", "backend_config", "human_transport"])]
    agent_socket_dir: Option<PathBuf>,
    /// Access group owning the 0660 agent socket.
    #[arg(long, requires = "agent_socket_dir")]
    agent_socket_gid: Option<u32>,
    /// Provider-owned lifetime for one-time human requests, in seconds.
    #[arg(long, env = "VAULTWARDEN_ACCESS_REQUEST_LIFETIME_SECONDS", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86400))]
    request_lifetime_seconds: u64,
    /// Provider-owned setup JSON; contains no reusable session or password.
    #[arg(long)]
    backend_config: Option<PathBuf>,
    /// Provider-owned PEM certificate chain trusted by the human's browser.
    #[arg(long, requires = "ui_tls_key", requires = "backend_config")]
    ui_tls_cert: Option<PathBuf>,
    /// Provider-owned, unencrypted PEM private key for the loopback HTTPS identity.
    #[arg(long, requires = "ui_tls_cert", requires = "backend_config")]
    ui_tls_key: Option<PathBuf>,
    /// Opt-in direct LAN/VPN mutually authenticated companion endpoint.
    #[arg(long, requires_all = ["backend_config", "companion_tls_cert", "companion_tls_key", "companion_client_ca"], conflicts_with = "ui_tls_cert")]
    companion_listen: Option<std::net::SocketAddr>,
    #[arg(long, requires = "companion_listen")]
    companion_tls_cert: Option<PathBuf>,
    #[arg(long, requires = "companion_listen")]
    companion_tls_key: Option<PathBuf>,
    /// Trusted CA for companion identities and enrollment certificate validation.
    #[arg(long)]
    companion_client_ca: Option<PathBuf>,
    /// Offline trusted-console enrollment; daemon must be stopped.
    #[arg(long, requires_all = ["companion_client_ca", "companion_label"], conflicts_with_all = ["companion_revoke", "companion_list", "backend_config"])]
    companion_enroll_cert: Option<PathBuf>,
    #[arg(long, requires = "label_mode")]
    companion_label: Option<String>,
    /// Offline first-companion step for the setup helper: sign the companion's
    /// request (DER on standard input) with the state's companion CA and enroll
    /// the issued leaf; prints JSON. Daemon must be stopped.
    #[arg(long, requires = "companion_label", conflicts_with_all = SETUP_MODE_CONFLICTS)]
    companion_issue_and_enroll: bool,
    /// Pair one companion on another machine, offline: prints an invitation,
    /// serves it on `--companion-listen` for at most 10 minutes, takes the
    /// 8-digit code the companion shows on standard input, then issues and
    /// enrolls its certificate; prints JSON lines. Daemon must be stopped.
    #[arg(long, requires_all = ["companion_listen", "companion_label"], conflicts_with_all = PAIR_MODE_CONFLICTS)]
    companion_pair: bool,
    /// Pairing: the address or DNS name the companion connects to, when it is
    /// not the listening address. The provider certificate must name it.
    #[arg(long, requires = "companion_pair")]
    companion_host: Option<String>,
    /// Setup helper: create the provider server identity and the companion CA in
    /// the state root (the server CA key is discarded); prints JSON. Daemon must be stopped.
    #[arg(long, conflicts_with_all = SETUP_MODE_CONFLICTS, conflicts_with = "companion_issue_and_enroll")]
    setup_provider_tls: bool,
    /// Which SANs `--setup-provider-tls` accepts: `loopback` (the default:
    /// 127.0.0.1/::1 and .local/.localhost names) or `companion` (also private
    /// addresses and any valid lowercase DNS name, for a companion on another
    /// machine; public addresses are always refused).
    #[arg(long, requires = "setup_provider_tls", value_parser = TlsScope::NAMES)]
    tls_scope: Option<String>,
    /// IP SAN of the provider certificate; repeatable. Loopback scope: 127.0.0.1
    /// or ::1. Companion scope: also 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7.
    #[arg(long, requires = "setup_provider_tls")]
    tls_server_ip: Vec<std::net::IpAddr>,
    /// DNS SAN of the provider certificate; repeatable. Loopback scope:
    /// `.local`/`.localhost` names. Companion scope: any valid lowercase name.
    #[arg(long, requires = "setup_provider_tls")]
    tls_server_dns: Vec<String>,
    /// Provider leaf validity in days (1-825; default 397).
    #[arg(long, requires = "setup_provider_tls")]
    tls_days: Option<u32>,
    /// Re-issue the server identity over existing files; keeps the companion CA.
    #[arg(long, requires = "setup_provider_tls")]
    tls_replace: bool,
    /// Offline revocation by exact enrolled certificate fingerprint.
    #[arg(long, conflicts_with_all = ["companion_enroll_cert", "companion_list", "backend_config"])]
    companion_revoke: Option<String>,
    #[arg(long, conflicts_with_all = ["companion_enroll_cert", "companion_revoke", "backend_config"])]
    companion_list: bool,
    /// Explicit offline administrator grant for an already enrolled certificate.
    #[arg(long, conflicts_with_all = ["companion_enroll_cert", "companion_revoke", "companion_list", "backend_config"])]
    companion_grant_admin: Option<String>,
    /// Explicit stopped-provider reconciliation; never claims the original remote action succeeded.
    #[arg(long, requires_all = ["companion_reconcile_kind", "companion_reconcile_id"], conflicts_with_all = ["companion_enroll_cert", "companion_revoke", "companion_list", "companion_grant_admin", "backend_config"])]
    companion_reconcile_action: Option<String>,
    #[arg(long, requires = "companion_reconcile_action", value_parser = ["approval_client", "requester_agent"])]
    companion_reconcile_kind: Option<String>,
    #[arg(long, requires = "companion_reconcile_action")]
    companion_reconcile_id: Option<String>,
    /// Exact original client certificate; required when no action receipt exists.
    #[arg(long, requires = "companion_reconcile_action")]
    companion_reconcile_actor: Option<String>,
    /// Provision the API client secret from standard input (prompted without
    /// echo on a terminal; never an argument) into the provider secret store.
    #[arg(long, conflicts_with_all = ["companion_enroll_cert", "companion_revoke", "companion_list", "companion_grant_admin", "companion_reconcile_action", "backend_config", "agent_socket_dir"])]
    store_bootstrap_secret: bool,
    /// Read-only Linux host prerequisite report: one JSON object on stdout; exit 0
    /// when every check passes, 1 otherwise. Takes no other argument.
    #[arg(long, exclusive = true)]
    check_host: bool,
}
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
const SETUP_MODE_CONFLICTS: [&str; 10] = [
    "companion_enroll_cert",
    "companion_revoke",
    "companion_list",
    "companion_grant_admin",
    "companion_reconcile_action",
    "store_bootstrap_secret",
    "backend_config",
    "agent_socket_dir",
    "companion_listen",
    "ui_tls_cert",
];
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[path = "vaultwarden_accessd_parts/check_host.rs"]
mod check_host;
// The TLS options too: the pairing mode takes the identity from the state root.
// clap drops a requirement (`--companion-listen` needs them) that conflicts with
// an option that is present.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
const PAIR_MODE_CONFLICTS: [&str; 14] = [
    "companion_enroll_cert",
    "companion_issue_and_enroll",
    "setup_provider_tls",
    "companion_revoke",
    "companion_list",
    "companion_grant_admin",
    "companion_reconcile_action",
    "store_bootstrap_secret",
    "backend_config",
    "agent_socket_dir",
    "ui_tls_cert",
    "companion_tls_cert",
    "companion_tls_key",
    "companion_client_ca",
];
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[path = "vaultwarden_accessd_parts/pair_mode.rs"]
mod pair_mode;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
#[path = "vaultwarden_accessd_parts/setup_modes.rs"]
mod setup_modes;
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn main() -> ExitCode {
    if let Some(code) = check_host::run_if_requested(std::env::args_os().skip(1)) {
        return code;
    }
    let args = Args::parse();
    if args.setup_provider_tls || args.companion_issue_and_enroll {
        return setup_modes::run(&args);
    }
    if args.companion_pair {
        return pair_mode::run(&args);
    }
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => {
            eprintln!("vaultwarden-accessd: provider unavailable");
            ExitCode::FAILURE
        }
    }
}
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn run(args: Args) -> Result<(), ()> {
    // The installed native provider is a service account without a login
    // Keychain: its bootstrap secret and revocable session live in provider-owned
    // files under the state root (docs/macos-setup.md). Linux keeps Secret Service.
    #[cfg(target_os = "macos")]
    vaultwarden_cli::adapters::provider_secret_file::ProviderSecretFileStore::install_default(
        &args.state_root,
    )
    .map_err(|error| {
        eprintln!(
            "vaultwarden-accessd: cannot use the provider secret store: {}",
            vaultwarden_cli::adapters::session::keyring_error_class(&error)
        );
    })?;
    if args.store_bootstrap_secret {
        return store_bootstrap_secret();
    }
    if let Some(action) = &args.companion_reconcile_action {
        let receipt = Companion::reconcile_management_action(
            &args.state_root,
            action,
            args.companion_reconcile_kind.as_deref().ok_or(())?,
            args.companion_reconcile_id.as_deref().ok_or(())?,
            args.companion_reconcile_actor.as_deref(),
        )
        .map_err(|_error| ())?;
        println!("{receipt}");
        return Ok(());
    }
    if let Some(fingerprint) = &args.companion_grant_admin {
        return companion_identity::grant_administrator(&args.state_root, fingerprint)
            .map_err(|_error| ());
    }
    if let Some(certificate) = &args.companion_enroll_cert {
        let fingerprint = companion_identity::enroll(
            &args.state_root,
            certificate,
            args.companion_client_ca.as_deref().ok_or(())?,
            args.companion_label.as_deref().ok_or(())?,
        )
        .map_err(|_error| ())?;
        println!("{fingerprint}");
        return Ok(());
    }
    if let Some(fingerprint) = &args.companion_revoke {
        return companion_identity::revoke(&args.state_root, fingerprint).map_err(|_error| ());
    }
    if args.companion_list {
        let entries = companion_identity::list(&args.state_root).map_err(|_error| ())?;
        println!("{}", serde_json::to_string(&entries).map_err(|_error| ())?);
        return Ok(());
    }
    let runtime = tokio::runtime::Runtime::new().map_err(|_error| ())?;
    let (mut interrupt, mut term) = runtime.block_on(async {
        use tokio::signal::unix::{SignalKind, signal};
        Ok::<_, ()>((
            signal(SignalKind::interrupt()).map_err(|_error| ())?,
            signal(SignalKind::terminate()).map_err(|_error| ())?,
        ))
    })?;
    let mut supervisor = None;
    let mut provider = initialize_provider(&args.state_root, || {
        let contained = Arc::new(
            PlatformProcessSupervisor::installed(&args.state_root)
                .map_err(|_error| vaultwarden_cli::access::ports::SessionError::CleanupFailed)?,
        );
        contained
            .recover()
            .map_err(|_error| vaultwarden_cli::access::ports::SessionError::CleanupFailed)?;
        supervisor = Some(contained);
        clear_persisted_session()
    })?;
    let supervisor = supervisor.ok_or(())?;
    let Some(config) = args.backend_config.as_deref() else {
        // Preserve locked-only installations until human provisioning is complete.
        runtime.block_on(async {
            tokio::select! { _ = interrupt.recv() => {}, _ = term.recv() => {} }
        });
        return provider.shutdown().map_err(|_error| ());
    };
    // Blocking HTTP construction and destruction stay outside the async runtime.
    let backend = VaultwardenBackend::from_setup(config).map_err(|_error| ())?;
    let approval_authenticator = Arc::new(backend.approval_authenticator());
    let app = Arc::new(
        configured_application(
            &args,
            provider,
            Box::new(backend),
            Box::<MonotonicClock>::default(),
        )
        .map_err(|_error| ())?,
    );
    Companion::enforce_management_recovery(&args.state_root, &app);
    let execution_worker = ExecutionWorker::start(app.clone(), supervisor).map_err(|_error| ())?;
    let human_socket = HumanSocket::bind(&args.state_root).map_err(|_error| ())?;
    let agent_socket = args
        .agent_socket_dir
        .as_deref()
        .map(|directory| {
            AgentSocket::bind(directory, args.agent_socket_gid.ok_or(())?).map_err(|_error| ())
        })
        .transpose()?;
    let artifact = args.state_root.join("open-vaultwarden-access.html");
    let companion = args
        .companion_listen
        .map(|address| {
            let registry = args
                .state_root
                .join(vaultwarden_cli::adapters::companion_identity::STORE_FILE);
            let server = Companion::bind(
                address,
                args.companion_tls_cert.as_deref().ok_or(())?,
                args.companion_tls_key.as_deref().ok_or(())?,
                args.companion_client_ca.as_deref().ok_or(())?,
                &registry,
            )
            .map_err(|_error| ());
            if server.is_ok()
                && let Some(warning) =
                    vaultwarden_cli::adapters::companion_identity::absent_registry_warning(
                        &registry,
                    )
            {
                eprintln!("vaultwarden-accessd: warning: {warning}");
            }
            server.map(|server| {
                server
                    .with_approval_authenticator(approval_authenticator.clone())
                    .with_execution_dispatcher(execution_worker.dispatcher())
            })
        })
        .transpose()?;
    let ui = if companion.is_none() {
        Some(
            LoopbackUi::bind(
                &artifact,
                args.ui_tls_cert.as_deref().ok_or(())?,
                args.ui_tls_key.as_deref().ok_or(())?,
            )
            .map_err(|_error| ())?
            .with_approval_authenticator(approval_authenticator)
            .with_execution_dispatcher(execution_worker.dispatcher()),
        )
    } else {
        None
    };
    let launcher = match (&companion, &ui) {
        (Some(server), _) => server.request_launcher(),
        (_, Some(server)) => server.request_launcher(),
        _ => return Err(()),
    };
    let stop = Arc::new(AtomicBool::new(false));
    let agent_worker = agent_socket
        .map(|socket| runtime.spawn(socket.serve(app.clone(), launcher.clone(), stop.clone())));
    let human_worker = {
        let app = app.clone();
        let stop = stop.clone();
        std::thread::spawn(move || human_socket.serve(app, launcher, stop))
    };
    let worker = {
        let app = app.clone();
        let stop = stop.clone();
        std::thread::spawn(move || match (companion, ui) {
            (Some(server), _) => server.serve(app, stop),
            (_, Some(server)) => server.serve(app, stop),
            _ => Err(vaultwarden_cli::access::ports::SessionError::InvalidRequest),
        })
    };
    runtime.block_on(monitor_shutdown(
        app.clone(),
        async {
            tokio::select! { _ = interrupt.recv() => {}, _ = term.recv() => {} }
        },
        || {
            transport_finished(&worker, &human_worker)
                || execution_worker.is_finished()
                || agent_worker
                    .as_ref()
                    .is_some_and(|worker| worker.is_finished())
        },
    ));
    stop.store(true, Ordering::Release);
    let agent_cleanup = match agent_worker {
        Some(worker) => runtime
            .block_on(worker)
            .map_err(|_error| ())
            .and_then(|result| result.map_err(|_error| ())),
        None => Ok(()),
    };
    // Never short-circuit joining or final revocation on a worker error.
    let cleanup = join_then_revoke(worker, || {
        let human = human_worker
            .join()
            .map_err(|_error| ())
            .and_then(|result| result.map_err(|_error| ()));
        let memory = app.shutdown().map_err(|_error| ());
        let persisted = clear_persisted_session().map_err(|_error| ());
        memory.and(persisted).and(human)
    });
    let artifact_cleanup = clear_previous_launch(&artifact);
    let execution_cleanup = execution_worker.join().map_err(|_error| ());
    cleanup
        .and(artifact_cleanup)
        .and(execution_cleanup)
        .and(agent_cleanup)
}

/// Read the client secret from a no-echo prompt on a terminal, else one line of stdin.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn store_bootstrap_secret() -> Result<(), ()> {
    use std::io::{IsTerminal, Read};
    let refuse =
        |class: &str| eprintln!("vaultwarden-accessd: cannot store the bootstrap secret: {class}");
    let secret = if std::io::stdin().is_terminal() {
        zeroize::Zeroizing::new(
            rpassword::prompt_password("API client secret: ")
                .map_err(|_error| refuse("cannot read the secret from the terminal"))?,
        )
    } else {
        let mut raw = zeroize::Zeroizing::new(Vec::new());
        std::io::stdin()
            .take(4097)
            .read_to_end(&mut raw)
            .map_err(|_error| refuse("cannot read the secret from standard input"))?;
        let text = std::str::from_utf8(&raw).map_err(|_error| refuse("the secret is not UTF-8"))?;
        zeroize::Zeroizing::new(text.strip_suffix('\n').unwrap_or(text).to_owned())
    };
    if secret.is_empty() || secret.contains(['\n', '\r']) {
        eprintln!("vaultwarden-accessd: expected exactly one non-empty secret line");
        return Err(());
    }
    vaultwarden_cli::adapters::session::store_bootstrap_secret(
        &vaultwarden_cli::access::ports::SensitiveString::new(secret.to_string()),
    )
    .map_err(|class| refuse(&class))?;
    eprintln!("vaultwarden-accessd: bootstrap client secret stored");
    Ok(())
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn configured_application(
    args: &Args,
    provider: Provider,
    backend: Box<dyn vaultwarden_cli::access::ports::SecretBackend>,
    clock: Box<dyn vaultwarden_cli::access::ports::SessionClock>,
) -> Result<ProviderApplication, vaultwarden_cli::access::ports::SessionError> {
    ProviderApplication::new_with_request_lifetime(
        provider,
        backend,
        clock,
        Duration::from_secs(args.request_lifetime_seconds),
    )
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn transport_finished<U, H>(
    ui: &std::thread::JoinHandle<U>,
    human: &std::thread::JoinHandle<H>,
) -> bool {
    ui.is_finished() || human.is_finished()
}

/// Signal reception stays on the async driver; gate-taking status runs elsewhere.
#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
async fn monitor_shutdown(
    app: Arc<ProviderApplication>,
    signal: impl std::future::Future<Output = ()>,
    worker_finished: impl Fn() -> bool,
) {
    tokio::pin!(signal);
    loop {
        tokio::select! {
            _ = &mut signal => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                if worker_finished() || app.admission_closed() { break; }
                let status_app = app.clone();
                let status = tokio::task::spawn_blocking(move || status_app.status());
                tokio::select! {
                    _ = &mut signal => break,
                    result = status => if !matches!(result, Ok(Ok(_))) { break; },
                }
            }
        }
    }
    app.close_admission();
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn join_then_revoke(
    worker: std::thread::JoinHandle<Result<(), vaultwarden_cli::access::ports::SessionError>>,
    revoke: impl FnOnce() -> Result<(), ()>,
) -> Result<(), ()> {
    let serving = worker
        .join()
        .map_err(|_error| ())
        .and_then(|result| result.map_err(|_error| ()));
    let cleanup = revoke();
    cleanup.and(serving)
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn initialize_provider(
    root: &std::path::Path,
    clear: impl FnOnce() -> Result<(), vaultwarden_cli::access::ports::SessionError>,
) -> Result<Provider, ()> {
    Provider::start_with_cleanup(root, || {
        let keyring = clear().map_err(|_error| ());
        let launch = clear_previous_launch(&root.join("open-vaultwarden-access.html"));
        keyring.and(launch)
    })
    .map_err(|_error| ())
}

#[cfg(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64")))]
fn clear_previous_launch(path: &std::path::Path) -> Result<(), ()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(()),
    }
}

#[cfg(all(
    test,
    any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))
))]
mod tests {
    use super::*;

    #[test]
    fn companion_mode_is_explicit_and_allows_headless_agent_transport() {
        let base = [
            "accessd",
            "--state-root",
            "/private",
            "--backend-config",
            "/setup",
            "--agent-socket-dir",
            "/socket",
            "--agent-socket-gid",
            "7",
            "--companion-listen",
            "127.0.0.1:9443",
            "--companion-tls-cert",
            "/cert",
            "--companion-tls-key",
            "/key",
            "--companion-client-ca",
            "/ca",
        ];
        let args = Args::try_parse_from(base).unwrap();
        assert!(args.ui_tls_cert.is_none());
        assert!(args.companion_listen.is_some());
        for omitted in [
            "--companion-tls-cert",
            "--companion-tls-key",
            "--companion-client-ca",
        ] {
            let mut values = base.to_vec();
            let index = values.iter().position(|value| *value == omitted).unwrap();
            values.drain(index..index + 2);
            assert!(Args::try_parse_from(values).is_err());
        }
        assert!(
            Args::try_parse_from(base.into_iter().chain([
                "--ui-tls-cert",
                "/browser",
                "--ui-tls-key",
                "/browser-key"
            ]))
            .is_err()
        );
        assert!(
            Args::try_parse_from([
                "accessd",
                "--state-root",
                "/private",
                "--companion-enroll-cert",
                "/cert"
            ])
            .is_err()
        );
    }

    #[test]
    fn setup_helper_modes_are_exclusive_and_take_only_their_own_options() {
        let parse = |extra: &[&str]| {
            Args::try_parse_from(["accessd", "--state-root", "/private"].iter().chain(extra))
        };
        let tls = parse(&[
            "--setup-provider-tls",
            "--tls-server-ip",
            "127.0.0.1",
            "--tls-server-ip",
            "::1",
            "--tls-server-dns",
            "mac.local",
            "--tls-days",
            "30",
            "--tls-replace",
        ])
        .unwrap();
        assert!(tls.setup_provider_tls && tls.tls_replace);
        assert_eq!(tls.tls_server_ip.len(), 2);
        assert_eq!(tls.tls_days, Some(30));
        let issue = parse(&["--companion-issue-and-enroll", "--companion-label", "Mac"]).unwrap();
        assert!(issue.companion_issue_and_enroll);
        for refused in [
            &["--tls-days", "30"][..],
            &["--tls-replace"],
            &["--tls-server-ip", "127.0.0.1"],
            &["--companion-issue-and-enroll"],
            &["--companion-label", "Mac"],
            &[
                "--setup-provider-tls",
                "--companion-issue-and-enroll",
                "--companion-label",
                "Mac",
            ],
            &["--setup-provider-tls", "--backend-config", "/setup"],
            &["--setup-provider-tls", "--store-bootstrap-secret"],
            &["--setup-provider-tls", "--companion-list"],
            &[
                "--companion-issue-and-enroll",
                "--companion-label",
                "Mac",
                "--companion-enroll-cert",
                "/cert",
                "--companion-client-ca",
                "/ca",
            ],
            &[
                "--companion-issue-and-enroll",
                "--companion-label",
                "Mac",
                "--companion-grant-admin",
                "x",
            ],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
        // The existing offline enrollment keeps its own required options.
        assert!(
            parse(&[
                "--companion-enroll-cert",
                "/cert",
                "--companion-client-ca",
                "/ca",
                "--companion-label",
                "Mac"
            ])
            .is_ok()
        );
    }

    #[test]
    fn pairing_takes_its_identity_from_the_state_and_nothing_else() {
        let parse = |extra: &[&str]| {
            let base = ["accessd", "--state-root", "/private"];
            Args::try_parse_from(base.iter().chain(extra))
        };
        let pair = [
            "--companion-pair",
            "--companion-listen",
            "192.168.1.20:8443",
            "--companion-label",
            "Mac",
        ];
        let with = |extra: &[&'static str]| parse(&[&pair[..], extra].concat());
        let args = with(&["--companion-host", "laptop.lan"]).unwrap();
        assert!(args.companion_pair && args.companion_tls_cert.is_none());
        assert_eq!(args.companion_host.as_deref(), Some("laptop.lan"));
        assert!(with(&[]).is_ok());
        for refused in [
            &["--backend-config", "/setup"][..],
            &["--companion-tls-cert", "/cert"],
            &["--companion-tls-key", "/key"],
            &["--companion-client-ca", "/ca"],
            &["--companion-list"],
            &["--companion-revoke", "x"],
            &["--companion-grant-admin", "x"],
            &["--companion-issue-and-enroll"],
            &["--companion-enroll-cert", "/cert"],
            &["--setup-provider-tls"],
            &["--store-bootstrap-secret"],
        ] {
            assert!(with(refused).is_err(), "{refused:?}");
        }
        assert!(parse(&pair[..3]).is_err(), "no label");
        assert!(parse(&["--companion-pair", "--companion-label", "Mac"]).is_err());
        assert!(parse(&["--companion-host", "laptop.lan"]).is_err());
        // Without the mode, the listener still needs everything it needed.
        assert!(parse(&pair[1..3]).is_err());
    }

    #[test]
    fn tls_scope_defaults_to_loopback_and_only_names_a_known_scope() {
        let parse = |extra: &[&str]| {
            Args::try_parse_from(["accessd", "--state-root", "/private"].iter().chain(extra))
        };
        let default = parse(&["--setup-provider-tls", "--tls-server-ip", "127.0.0.1"]).unwrap();
        assert_eq!(default.tls_scope, None);
        for scope in TlsScope::NAMES {
            let args = parse(&[
                "--setup-provider-tls",
                "--tls-scope",
                scope,
                "--tls-server-ip",
                "192.168.1.20",
            ])
            .unwrap();
            assert_eq!(args.tls_scope.as_deref(), Some(scope));
            assert!(TlsScope::from_name(scope).is_some());
        }
        assert_eq!(TlsScope::from_name("companion"), Some(TlsScope::Companion));
        assert_eq!(TlsScope::default(), TlsScope::Loopback);
        for refused in [
            &["--setup-provider-tls", "--tls-scope", "public"][..],
            &["--setup-provider-tls", "--tls-scope", "Companion"],
            &["--tls-scope", "companion"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn check_host_is_intercepted_only_alone() {
        let args = |values: &[&str]| {
            values
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
                .into_iter()
        };
        assert!(check_host::run_if_requested(args(&["--state-root", "/private"])).is_none());
        assert!(check_host::run_if_requested(args(&[])).is_none());
        // Anything but exactly `--check-host` goes to clap, where the flag is
        // exclusive: a usage error (exit 2), never the report.
        for refused in [
            &["--check-host", "--state-root", "/private"][..],
            &["--state-root", "/private", "--check-host"],
            &["--check-host", "--check-host"],
            &["--check-host", "--setup-provider-tls"],
            &["--backend-config", "--check-host"],
            &[
                "--state-root",
                "/private",
                "--backend-config",
                "--check-host",
            ],
            &["--", "--check-host"],
            &["--state-root", "/private", "--", "--check-host"],
        ] {
            assert!(
                check_host::run_if_requested(args(refused)).is_none(),
                "{refused:?}"
            );
            let error = Args::try_parse_from(std::iter::once(&"accessd").chain(refused))
                .err()
                .unwrap_or_else(|| panic!("{refused:?} parsed"));
            assert_eq!(error.exit_code(), 2, "{refused:?}: {error}");
        }
    }

    #[test]
    fn agent_listener_requires_explicit_paired_options_backend_and_tls() {
        for extra in [
            vec!["--agent-socket-dir", "/socket"],
            vec!["--agent-socket-gid", "7"],
            vec!["--agent-socket-dir", "/socket", "--agent-socket-gid", "7"],
        ] {
            assert!(
                Args::try_parse_from(
                    ["accessd", "--state-root", "/private"]
                        .into_iter()
                        .chain(extra)
                )
                .is_err()
            );
        }
        for tls in [
            vec![],
            vec!["--ui-tls-cert", "/cert"],
            vec!["--ui-tls-key", "/key"],
        ] {
            assert!(
                Args::try_parse_from(
                    [
                        "accessd",
                        "--state-root",
                        "/private",
                        "--backend-config",
                        "/setup",
                        "--agent-socket-dir",
                        "/socket",
                        "--agent-socket-gid",
                        "7",
                    ]
                    .into_iter()
                    .chain(tls)
                )
                .is_err()
            );
        }
        let args = Args::try_parse_from([
            "accessd",
            "--state-root",
            "/private",
            "--backend-config",
            "/setup",
            "--agent-socket-dir",
            "/socket",
            "--agent-socket-gid",
            "7",
            "--ui-tls-cert",
            "/cert",
            "--ui-tls-key",
            "/key",
        ])
        .unwrap();
        assert_eq!(args.agent_socket_gid, Some(7));
        assert_eq!(args.agent_socket_dir, Some(PathBuf::from("/socket")));
        assert!(
            Args::try_parse_from(["accessd", "--state-root", "/private"])
                .unwrap()
                .agent_socket_dir
                .is_none()
        );
    }

    #[test]
    fn lifetime_is_provider_configured_with_five_minute_default_and_bounds() {
        let args = Args::try_parse_from(["accessd", "--state-root", "/private"]).unwrap();
        assert_eq!(args.request_lifetime_seconds, 300);
        let args = Args::try_parse_from([
            "accessd",
            "--state-root",
            "/private",
            "--request-lifetime-seconds",
            "42",
        ])
        .unwrap();
        assert_eq!(args.request_lifetime_seconds, 42);
        for invalid in ["0", "86401", "-1"] {
            assert!(
                Args::try_parse_from([
                    "accessd",
                    "--state-root",
                    "/private",
                    "--request-lifetime-seconds",
                    invalid
                ])
                .is_err()
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn startup_cleans_before_corrupt_missing_or_unsafe_state_and_preserves_competing_owner() {
        use std::os::unix::fs::PermissionsExt;
        for problem in ["corrupt", "missing", "unsafe"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let root = dir.path().join("provider");
            let provider = initialize_provider(&root, || Ok(())).unwrap();
            let state = root.join("provider-state.json");
            let artifact = root.join("open-vaultwarden-access.html");
            std::fs::write(&artifact, "stale-launch-capability").unwrap();
            let cleared = AtomicBool::new(false);
            assert!(
                initialize_provider(&root, || {
                    cleared.store(true, Ordering::Release);
                    Ok(())
                })
                .is_err()
            );
            assert!(!cleared.load(Ordering::Acquire));
            assert!(artifact.exists());
            drop(provider);
            match problem {
                "corrupt" => std::fs::write(&state, "malformed state").unwrap(),
                "missing" => std::fs::remove_file(&state).unwrap(),
                _ => std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644))
                    .unwrap(),
            }
            assert!(
                initialize_provider(&root, || {
                    cleared.store(true, Ordering::Release);
                    Ok(())
                })
                .is_err()
            );
            assert!(cleared.load(Ordering::Acquire));
            assert!(!artifact.exists());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn no_config_startup_removes_stale_launch_even_when_keyring_cleanup_fails() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path().join("provider");
        drop(Provider::start(&root).unwrap());
        let artifact = root.join("open-vaultwarden-access.html");
        for succeeds in [true, false] {
            std::fs::write(&artifact, "old launch").unwrap();
            let result = initialize_provider(&root, || {
                if succeeds {
                    Ok(())
                } else {
                    Err(vaultwarden_cli::access::ports::SessionError::CleanupFailed)
                }
            });
            assert_eq!(result.is_ok(), succeeds);
            assert!(!artifact.exists());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn signal_driver_closes_admission_while_status_waits_on_delayed_unlock() {
        use std::sync::mpsc;
        use vaultwarden_cli::access::ports::*;
        struct DelayedBackend(mpsc::Sender<()>, mpsc::Receiver<()>);
        impl ProviderSession for DelayedBackend {
            fn probe_compatibility(&mut self) -> Result<(), SessionError> {
                Ok(())
            }
            fn unlock(&mut self, _: SensitiveString) -> Result<Duration, SessionError> {
                self.0.send(()).unwrap();
                self.1
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_error| SessionError::BackendUnavailable)?;
                Ok(Duration::from_secs(900))
            }
            fn clear(&mut self) -> Result<(), SessionError> {
                Ok(())
            }
        }
        impl SecretBackend for DelayedBackend {
            fn eligible(&mut self, _: &CredentialBinding<'_>) -> Result<bool, SessionError> {
                panic!("unused")
            }
            fn resolve(
                &mut self,
                _: &CredentialBinding<'_>,
            ) -> Result<Vec<SensitiveString>, SessionError> {
                panic!("unused")
            }
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let app = Arc::new(
            ProviderApplication::new(
                Provider::start(dir.path().join("provider")).unwrap(),
                Box::new(DelayedBackend(entered_tx, resume_rx)),
                Box::<MonotonicClock>::default(),
            )
            .unwrap(),
        );
        let pending = {
            let app = app.clone();
            std::thread::spawn(move || app.authenticate(SensitiveString::new("synthetic".into())))
        };
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (signal_tx, signal_rx) = tokio::sync::oneshot::channel();
        let (poll_tx, poll_rx) = tokio::sync::oneshot::channel();
        let poll_tx = std::sync::Mutex::new(Some(poll_tx));
        let observed = runtime.block_on(async {
            let monitor = monitor_shutdown(
                app.clone(),
                async {
                    let _ignored = signal_rx.await;
                },
                || {
                    if let Some(tx) = poll_tx.lock().unwrap().take() {
                        let _ignored = tx.send(());
                    }
                    false
                },
            );
            let signal = async {
                poll_rx.await.unwrap();
                signal_tx.send(()).unwrap();
            };
            tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(monitor, signal);
            })
            .await
        });
        // Always release the backend, even if a regression delayed the signal.
        resume_tx.send(()).unwrap();
        let outcome = pending.join().unwrap();
        assert!(observed.is_ok());
        assert_eq!(outcome, Err(SessionError::Locked));
        assert_eq!(
            app.authenticate(SensitiveString::new("later".into())),
            Err(SessionError::Locked)
        );
        app.shutdown().unwrap();
    }

    #[test]
    fn worker_success_error_and_panic_all_join_before_final_revocation() {
        for outcome in 0..3 {
            let usable = Arc::new(AtomicBool::new(false));
            let worker = {
                let usable = usable.clone();
                std::thread::spawn(move || {
                    // Represents an already-admitted unlock finishing at shutdown.
                    usable.store(true, Ordering::Release);
                    match outcome {
                        0 => Ok(()),
                        1 => Err(vaultwarden_cli::access::ports::SessionError::BackendUnavailable),
                        _ => panic!("synthetic worker failure"),
                    }
                })
            };
            let result = join_then_revoke(worker, || {
                assert!(usable.load(Ordering::Acquire));
                usable.store(false, Ordering::Release);
                Ok(())
            });
            assert_eq!(result.is_ok(), outcome == 0);
            assert!(!usable.load(Ordering::Acquire));
        }
        let worker = std::thread::spawn(|| Ok(()));
        assert_eq!(join_then_revoke(worker, || Err(())), Err(()));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn no_config_startup_clears_injected_keyring_and_cleanup_error_blocks_start() {
        use vaultwarden_cli::adapters::session::{
            BOOTSTRAP_ACCOUNT, KEYRING_SERVICE, SESSION_ACCOUNT,
        };
        keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
        let session = keyring_core::Entry::new(KEYRING_SERVICE, SESSION_ACCOUNT).unwrap();
        let bootstrap = keyring_core::Entry::new(KEYRING_SERVICE, BOOTSTRAP_ACCOUNT).unwrap();
        session.set_password("stale-session-sentinel").unwrap();
        bootstrap.set_password("bootstrap-sentinel").unwrap();
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path().join("provider");
        let args =
            Args::try_parse_from(["accessd", "--state-root", root.to_str().unwrap()]).unwrap();
        assert!(args.backend_config.is_none());
        let mut provider = initialize_provider(&args.state_root, clear_persisted_session).unwrap();
        assert!(matches!(
            session.get_password(),
            Err(keyring_core::Error::NoEntry)
        ));
        assert_eq!(bootstrap.get_password().unwrap(), "bootstrap-sentinel");
        assert_eq!(
            provider.lock_state(),
            vaultwarden_cli::access::provider::ProviderLockState::Locked
        );
        provider.shutdown().unwrap();
        drop(provider);
        assert!(
            initialize_provider(&dir.path().join("blocked"), || Err(
                vaultwarden_cli::access::ports::SessionError::CleanupFailed
            ))
            .is_err()
        );
        assert!(dir.path().join("blocked/provider-state.json").exists());
        let _active = initialize_provider(&args.state_root, clear_persisted_session).unwrap();
        let called = AtomicBool::new(false);
        assert!(
            initialize_provider(&args.state_root, || {
                called.store(true, Ordering::Release);
                Ok(())
            })
            .is_err()
        );
        assert!(!called.load(Ordering::Acquire));
        keyring_core::unset_default_store();
    }

    #[test]
    fn launch_cleanup_accepts_absence_removes_old_capability_and_rejects_failure() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("launch.html");
        assert_eq!(clear_previous_launch(&artifact), Ok(()));
        std::fs::write(&artifact, "stale-launch-capability").unwrap();
        assert_eq!(clear_previous_launch(&artifact), Ok(()));
        assert!(!artifact.exists());
        std::fs::create_dir(&artifact).unwrap();
        assert_eq!(clear_previous_launch(&artifact), Err(()));
        assert!(artifact.is_dir());
    }
    #[test]
    fn either_transport_finishing_requires_provider_shutdown() {
        for first in [0, 1] {
            let (ui_send, ui_receive) = std::sync::mpsc::channel();
            let (human_send, human_receive) = std::sync::mpsc::channel();
            let ui = std::thread::spawn(move || ui_receive.recv().unwrap());
            let human = std::thread::spawn(move || human_receive.recv().unwrap());
            assert!(!transport_finished(&ui, &human));
            if first == 0 {
                ui_send.send(()).unwrap();
            } else {
                human_send.send(()).unwrap();
            }
            let finished = if first == 0 { &ui } else { &human };
            let limit = std::time::Instant::now() + Duration::from_secs(2);
            while !finished.is_finished() && std::time::Instant::now() < limit {
                std::thread::yield_now();
            }
            let observed = finished.is_finished() && transport_finished(&ui, &human);
            if first == 0 {
                human_send.send(()).unwrap();
            } else {
                ui_send.send(()).unwrap();
            }
            ui.join().unwrap();
            human.join().unwrap();
            assert!(
                observed,
                "one finished transport must close provider admission"
            );
        }
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn configured_request_lifetime_controls_receipt_and_expiry() {
        use sha2::Digest;
        use std::{os::unix::fs::PermissionsExt, sync::atomic::AtomicU64};
        use vaultwarden_cli::{
            access::{direct_request::*, policy::*, ports::*},
            adapters::human_socket::{HumanCommand, HumanResponse, exchange},
        };
        struct Backend;
        impl ProviderSession for Backend {
            fn probe_compatibility(&mut self) -> Result<(), SessionError> {
                Ok(())
            }
            fn unlock(&mut self, _: SensitiveString) -> Result<Duration, SessionError> {
                Ok(Duration::from_secs(900))
            }
            fn clear(&mut self) -> Result<(), SessionError> {
                Ok(())
            }
        }
        impl SecretBackend for Backend {
            fn eligible(&mut self, _: &CredentialBinding<'_>) -> Result<bool, SessionError> {
                Ok(true)
            }
            fn resolve(
                &mut self,
                _: &CredentialBinding<'_>,
            ) -> Result<Vec<SensitiveString>, SessionError> {
                panic!("no execution")
            }
        }
        struct Clock(Arc<AtomicU64>);
        impl SessionClock for Clock {
            fn now(&self) -> Duration {
                Duration::from_secs(self.0.load(Ordering::SeqCst))
            }
            fn unix_seconds(&self) -> Result<u64, SessionError> {
                Ok(10000)
            }
        }
        struct Launcher;
        impl DirectReviewLauncher for Launcher {
            fn launch(&self, _: &str) -> Result<(), DirectRequestError> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = dir.path().join("provider");
        let args = Args::try_parse_from([
            "vaultwarden-accessd",
            "--state-root",
            root.to_str().unwrap(),
            "--request-lifetime-seconds",
            "7",
        ])
        .unwrap();
        let clock = Arc::new(AtomicU64::new(50));
        let app = Arc::new(
            configured_application(
                &args,
                Provider::start(&root).unwrap(),
                Box::new(Backend),
                Box::new(Clock(clock.clone())),
            )
            .unwrap(),
        );
        app.authenticate(SensitiveString::new("synthetic".into()))
            .unwrap();
        let image = dir.path().join("image");
        let bytes: &[u8] = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00\x01\x00\x00\x00\x78\x00\x40\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x40\x00\x38\x00\x01\x00\x40\x00\x00\x00\x00\x00\x01\x00\x00\x00\x05\x00\x00\x00\x78\x00\x00\x00\x00\x00\x00\x00\x78\x00\x40\x00\x00\x00\x00\x00\x78\x00\x40\x00\x00\x00\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\xb8\x3c\x00\x00\x00\xbf\x00\x00\x00\x00\x0f\x05";
        #[cfg(target_arch = "aarch64")]
        let native_bytes = {
            let mut native = bytes.to_vec();
            native[18..20].copy_from_slice(&183u16.to_le_bytes());
            // mov x0, #0; mov x8, #93; svc #0 (native Linux exit(0)).
            native[120..132].copy_from_slice(&[
                0x00, 0x00, 0x80, 0xd2, 0xa8, 0x0b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4,
            ]);
            native
        };
        #[cfg(target_arch = "aarch64")]
        let bytes = native_bytes.as_slice();
        std::fs::write(&image, bytes).unwrap();
        std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o500)).unwrap();
        let digest: String = sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let state_path = root.join("provider-state.json");
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        state["approved_images"] = serde_json::json!([{"id":"image","execution_root":dir.path(),"path":image,"sha256":digest,"profile":"reviewed_self_contained_elf64_v1"}]);
        std::fs::write(state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        app.activate_operation(OperationPolicyDraft {
            update: None,
            require_password: false,
            create: None,
            ssh: None,
            id: "deploy".into(),
            description: "Synthetic".into(),
            image_id: "image".into(),
            targets: vec!["staging".into()],
            arguments: vec![ArgumentSpec::Target],
            credentials: vec![LoginCredentialDraft {
                namespace: None,
                item_id: "11111111-1111-1111-1111-111111111111".into(),
                label: "Synthetic login".into(),
                use_type: CredentialUse::Login,
                field_mappings: vec![LoginFieldMapping {
                    field: LoginField::Password,
                    environment: "SYNTHETIC_PASSWORD".into(),
                }],
            }],
        })
        .unwrap();
        let socket = HumanSocket::bind(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let (app, stop) = (app.clone(), stop.clone());
            std::thread::spawn(move || socket.serve(app, Arc::new(Launcher), stop))
        };
        let HumanResponse::Submitted { receipt } = exchange(
            &root,
            HumanCommand::Request {
                submission: DirectSubmission {
                    operation: "deploy".into(),
                    revision: None,
                    values: vec!["staging".into()],
                },
            },
        )
        .unwrap() else {
            panic!("receipt required")
        };
        assert_eq!(receipt.expires_at_unix_seconds, 10007);
        assert_eq!(receipt.status, DirectStatus::Pending);
        clock.store(56, Ordering::SeqCst);
        assert!(matches!(
            exchange(
                &root,
                HumanCommand::Status {
                    id: receipt.id.clone()
                }
            )
            .unwrap(),
            HumanResponse::Status {
                state: DirectStatus::Pending
            }
        ));
        clock.store(57, Ordering::SeqCst);
        app.status().unwrap();
        assert!(matches!(
            exchange(&root, HumanCommand::Status { id: receipt.id }).unwrap(),
            HumanResponse::Status {
                state: DirectStatus::Expired
            }
        ));
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        app.shutdown().unwrap();
    }
}

#[cfg(not(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))))]
fn main() -> std::process::ExitCode {
    eprintln!("vaultwarden-accessd: unsupported platform; requires Linux");
    std::process::ExitCode::FAILURE
}
