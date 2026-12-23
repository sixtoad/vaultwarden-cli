//! Shared by the listeners' accept tests: the smallest provider they serve, and
//! for the two TLS listeners a client that pauses in the middle of the handshake.
use crate::access::{application::ProviderApplication, ports::*, provider::Provider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::{
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

struct Backend;
impl ProviderSession for Backend {
    fn probe_compatibility(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
    fn unlock(&mut self, _: SensitiveString) -> Result<Duration, SessionError> {
        Err(SessionError::AuthenticationFailed)
    }
    fn clear(&mut self) -> Result<(), SessionError> {
        Ok(())
    }
}
impl SecretBackend for Backend {
    fn eligible(&mut self, _: &CredentialBinding<'_>) -> Result<bool, SessionError> {
        panic!("a handshake reads no items")
    }
    fn resolve(&mut self, _: &CredentialBinding<'_>) -> Result<Vec<SensitiveString>, SessionError> {
        panic!("a handshake resolves no secrets")
    }
}

/// A locked provider in a private directory, and that directory.
pub(super) fn provider() -> (tempfile::TempDir, PathBuf, Arc<ProviderApplication>) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
    let root = dir.path().join("provider");
    // Opening the store on macOS reads the installed identities once. The test user
    // is both the provider and the operator, as it is on Linux.
    #[cfg(target_os = "macos")]
    let identities = |value| {
        super::native::identity::TEST_IDENTITIES.with(|identities| *identities.borrow_mut() = value)
    };
    #[cfg(target_os = "macos")]
    identities(Some(super::native::identity::Identities {
        provider_uid: unsafe { libc::geteuid() },
        provider_uuid: "synthetic-provider".into(),
        operator_uid: unsafe { libc::geteuid() },
        operator_uuid: "synthetic-operator".into(),
        human_gid: 20,
        agent_gid: 1,
        human_socket_dir: dir.path().join("human"),
        ssh_runtime_dir: dir.path().into(),
    }));
    let started = Provider::start(root.clone());
    #[cfg(target_os = "macos")]
    identities(None);
    let app = ProviderApplication::new(
        started.unwrap(),
        Box::new(Backend),
        Box::<super::session::MonotonicClock>::default(),
    )
    .unwrap();
    (dir, root, Arc::new(app))
}

pub(super) fn write_private(root: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
    path
}

/// The server certificate and key both listeners' clients below trust.
pub(super) fn server_identity(root: &Path) -> (PathBuf, PathBuf) {
    (
        write_private(
            root,
            "server.pem",
            include_bytes!("../../tests/fixtures/provider-tls/server.pem"),
        ),
        write_private(
            root,
            "server-key.pem",
            include_bytes!("../../tests/fixtures/provider-tls/server-key.pem"),
        ),
    )
}

/// Send half of the TLS ClientHello, pause, then finish the handshake and the
/// request. Returns the reply. The pause is a read that must time out: a server
/// that gives up on late bytes ends it at once with an EOF or an alert, so the
/// outcome does not depend on how long the pause is.
pub(super) fn paused_exchange(
    address: SocketAddr,
    identity: Option<(&[u8], &[u8])>,
    request: &str,
) -> String {
    crate::install_rustls_crypto_provider();
    let ca = include_bytes!("../../tests/fixtures/provider-tls/ca.pem");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca).unwrap())
        .unwrap();
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let config = match identity {
        Some((certificate, key)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(certificate).unwrap()],
                PrivateKeyDer::from_pem_slice(key).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let mut connection = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut hello = Vec::new();
    connection.write_tls(&mut hello).unwrap();
    let (first, rest) = hello.split_at(hello.len() / 2);

    let mut socket = TcpStream::connect(address).unwrap();
    socket.write_all(first).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let paused = socket.read(&mut [0]);
    assert!(
        matches!(&paused, Err(error)
            if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
        "the server gave up during the pause: {paused:?}"
    );
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.write_all(rest).unwrap();
    let mut stream = rustls::StreamOwned::new(connection, socket);
    stream.write_all(request.as_bytes()).unwrap();
    let mut reply = String::new();
    // The server closes without a TLS close_notify once it has replied.
    let _ignored = stream.read_to_string(&mut reply);
    reply
}
