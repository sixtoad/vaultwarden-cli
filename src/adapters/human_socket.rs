//! Private, bounded human-only Unix transport. No browser capability crosses it.
use crate::access::{
    agent_binding::{AgentBindingView, AgentPairing},
    application::ProviderApplication,
    direct_request::{
        AuthenticatedHuman, DirectRequestError, DirectStatus, DirectSubmission, SubmissionReceipt,
    },
    enrollment::{EnrollmentView, HumanEnrollmentError, InvitationRequest, IssuedInvitation},
    history::HistoryEvent,
    policy::{ImageRegistration, OperationMetadata, OperationPolicyDraft, OperationSummary},
    ports::DirectReviewLauncher,
    provisioning::ProvisioningError,
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const SOCKET_NAME: &str = "human.sock";
const MAX_FRAME: usize = 2 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_WORKERS: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanMessage {
    pub version: u8,
    pub command: HumanCommand,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanCommand {
    ImageRegister { image: ImageRegistration },
    ImageList {},
    ImageShow { id: String },
    OperationCreate { policy: Box<OperationPolicyDraft> },
    OperationList {},
    OperationShow { id: String },
    Request { submission: DirectSubmission },
    Status { id: String },
    History { limit: Option<u32> },
    ReconcileWrite { request_id: String, item_id: String },
    AgentPair { pairing: AgentPairing },
    AgentList {},
    AgentRevoke { id: String },
    EnrollInvite { invitation: InvitationRequest },
    EnrollList {},
    EnrollApprove { id: String, code: String },
    EnrollCancel { id: String },
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanResponse {
    ImageRegistered {
        image: ImageRegistration,
    },
    Images {
        images: Vec<ImageRegistration>,
    },
    Image {
        image: ImageRegistration,
    },
    OperationCreated {
        operation: OperationSummary,
    },
    Operations {
        operations: Vec<OperationSummary>,
    },
    Operation {
        operation: Box<OperationMetadata>,
    },
    ProvisioningRejected {
        reason: ProvisioningError,
    },
    Submitted {
        receipt: SubmissionReceipt,
    },
    Status {
        state: DirectStatus,
    },
    History {
        events: Vec<HistoryEvent>,
    },
    WriteReconciled {
        receipt: crate::secret_storage::WriteReceipt,
    },
    AgentPaired {
        agent: AgentBindingView,
    },
    Agents {
        agents: Vec<AgentBindingView>,
    },
    AgentRevoked {
        agent: AgentBindingView,
    },
    Rejected {
        reason: DirectRequestError,
    },
    EnrollInvited {
        invitation: IssuedInvitation,
    },
    Enrollments {
        enrollments: Vec<EnrollmentView>,
    },
    Enrollment {
        enrollment: EnrollmentView,
    },
    EnrollmentRejected {
        reason: HumanEnrollmentError,
    },
    InvalidRequest,
    Unauthorized,
    Unavailable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HumanTransportError;
impl std::fmt::Display for HumanTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("human transport unavailable")
    }
}
impl std::error::Error for HumanTransportError {}

pub struct HumanSocket {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}
impl HumanSocket {
    /// Caller holds the provider's stable lifecycle lock before binding.
    pub fn bind(root: &Path) -> Result<Self, HumanTransportError> {
        #[cfg(target_os = "macos")]
        let _state_root = root;
        #[cfg(target_os = "macos")]
        let native_identity =
            super::native::identity::load().map_err(|_error| HumanTransportError)?;
        #[cfg(target_os = "macos")]
        let root = native_identity.human_socket_dir.as_path();
        private_directory(root)?;
        let path = root.join(SOCKET_NAME);
        if let Some(metadata) = existing_socket_metadata(fs::symlink_metadata(&path))? {
            private_socket(&metadata)?;
            match connect_private(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(&path).map_err(|_error| HumanTransportError)?;
                }
                _ => return Err(HumanTransportError),
            }
        }
        let listener = UnixListener::bind(&path).map_err(|_error| HumanTransportError)?;
        let metadata = fs::symlink_metadata(&path).map_err(|_error| HumanTransportError)?;
        let socket = Self {
            listener,
            path,
            identity: (metadata.dev(), metadata.ino()),
        };
        fs::set_permissions(
            &socket.path,
            fs::Permissions::from_mode(if cfg!(target_os = "macos") {
                0o660
            } else {
                0o600
            }),
        )
        .map_err(|_error| HumanTransportError)?;
        #[cfg(target_os = "macos")]
        {
            let path = std::ffi::CString::new(socket.path.as_os_str().as_bytes())
                .map_err(|_error| HumanTransportError)?;
            if unsafe {
                libc::chown(
                    path.as_ptr(),
                    native_identity.provider_uid,
                    native_identity.human_gid,
                )
            } != 0
            {
                return Err(HumanTransportError);
            }
        }
        socket
            .listener
            .set_nonblocking(true)
            .map_err(|_error| HumanTransportError)?;
        Ok(socket)
    }

    pub fn serve(
        self,
        app: Arc<ProviderApplication>,
        launcher: Arc<dyn DirectReviewLauncher>,
        stop: Arc<AtomicBool>,
    ) -> Result<(), HumanTransportError> {
        let mut workers = Vec::<std::thread::JoinHandle<()>>::new();
        let result = loop {
            if reap_finished_workers(&mut workers) {
                break Err(HumanTransportError);
            }
            if stop.load(Ordering::Acquire) {
                break Ok(());
            }
            match accepted_connection(self.listener.accept()) {
                Ok(Some(stream)) => {
                    if workers.len() >= MAX_WORKERS {
                        drop(stream);
                        continue;
                    }
                    // Peer identity is authenticated before any bytes are decoded.
                    let owner = match authenticate_peer(&stream) {
                        Ok(owner) => owner,
                        Err(_) => {
                            drop(stream);
                            continue;
                        }
                    };
                    let app = app.clone();
                    let launcher = launcher.clone();
                    workers.push(std::thread::spawn(move || {
                        serve_one(stream, owner, &app, launcher.as_ref());
                    }));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(error) => break Err(error),
            }
        };
        // Publish closure before joining requests already admitted on either transport.
        app.close_admission();
        let mut clean = result;
        for worker in workers {
            if worker.join().is_err() {
                clean = Err(HumanTransportError);
            }
        }
        clean
    }
}
impl Drop for HumanSocket {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && (metadata.dev(), metadata.ino()) == self.identity
            && metadata.file_type().is_socket()
        {
            let _ignored = fs::remove_file(&self.path);
        }
    }
}

/// Release completed capacity and preserve any worker failure for the caller.
fn reap_finished_workers(workers: &mut Vec<std::thread::JoinHandle<()>>) -> bool {
    let mut worker_failed = false;
    for index in (0..workers.len()).rev() {
        if workers[index].is_finished() {
            worker_failed |= workers.swap_remove(index).join().is_err();
        }
    }
    worker_failed
}

/// An empty nonblocking backlog is retryable; a broken listener closes admission.
fn accepted_connection(
    result: std::io::Result<(UnixStream, std::os::unix::net::SocketAddr)>,
) -> Result<Option<UnixStream>, HumanTransportError> {
    match result {
        Ok((stream, _)) => Ok(Some(stream)),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(_) => Err(HumanTransportError),
    }
}

/// Only absence permits initial creation; other lookup failures cannot justify
/// proceeding to bind, even if a second filesystem operation might succeed.
fn existing_socket_metadata(
    result: std::io::Result<fs::Metadata>,
) -> Result<Option<fs::Metadata>, HumanTransportError> {
    match result {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(HumanTransportError),
    }
}

/// Nonblocking Unix connect fails immediately when the listener backlog is full.
fn connect_private(path: &Path) -> std::io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (destination, source) in address.sun_path.iter_mut().zip(bytes) {
        *destination = *source as libc::c_char;
    }
    #[cfg(target_os = "linux")]
    let stream = {
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        unsafe { UnixStream::from_raw_fd(fd) }
    };
    #[cfg(target_os = "macos")]
    let stream = super::native::platform::socket()?;
    let result = unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}
fn authenticate_peer(stream: &UnixStream) -> Result<AuthenticatedHuman, HumanTransportError> {
    let uid = peer_uid(stream)?;
    #[cfg(target_os = "linux")]
    require_human_uid(uid, unsafe { libc::geteuid() })?;
    #[cfg(target_os = "macos")]
    require_human_uid(
        uid,
        super::native::identity::load()
            .map_err(|_error| HumanTransportError)?
            .operator_uid,
    )?;
    Ok(AuthenticatedHuman::from_peer_uid(uid))
}

fn require_human_uid(uid: u32, provider_uid: u32) -> Result<(), HumanTransportError> {
    if uid != provider_uid {
        return Err(HumanTransportError);
    }
    Ok(())
}
fn private_metadata(
    expected_kind: bool,
    uid: u32,
    mode: u32,
    owner_uid: u32,
    permissions: u32,
) -> Result<(), HumanTransportError> {
    if !expected_kind || uid != owner_uid || mode & 0o777 != permissions {
        return Err(HumanTransportError);
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn private_directory(root: &Path) -> Result<(), HumanTransportError> {
    let metadata = fs::symlink_metadata(root).map_err(|_error| HumanTransportError)?;
    private_metadata(
        metadata.is_dir(),
        metadata.uid(),
        metadata.mode(),
        unsafe { libc::geteuid() },
        0o700,
    )
}
#[cfg(target_os = "linux")]
fn private_socket(metadata: &fs::Metadata) -> Result<(), HumanTransportError> {
    private_metadata(
        metadata.file_type().is_socket(),
        metadata.uid(),
        metadata.mode(),
        unsafe { libc::geteuid() },
        0o600,
    )
}
#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<u32, HumanTransportError> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    validated_peer_uid(result, size, credentials.uid)
}
#[cfg(target_os = "linux")]
fn validated_peer_uid(
    result: libc::c_int,
    returned_size: libc::socklen_t,
    uid: libc::uid_t,
) -> Result<u32, HumanTransportError> {
    if result != 0 || returned_size as usize != std::mem::size_of::<libc::ucred>() {
        return Err(HumanTransportError);
    }
    Ok(uid)
}
#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> Result<u32, HumanTransportError> {
    let (mut uid, mut gid) = (0, 0);
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        Err(HumanTransportError)
    } else {
        Ok(uid)
    }
}
/// The root-owned record naming the installed native endpoints.
#[cfg(target_os = "macos")]
pub const INSTALLED_IDENTITIES_PATH: &str = super::native::identity::IDENTITIES_PATH;
/// The installed native human endpoint directory from the root-owned identity
/// record, used by `vw-access` when no `--state-root` is given on macOS.
#[cfg(target_os = "macos")]
pub fn installed_human_socket_dir() -> Option<std::path::PathBuf> {
    super::native::identity::load()
        .ok()
        .map(|config| config.human_socket_dir)
}
#[cfg(target_os = "macos")]
fn private_directory(root: &Path) -> Result<(), HumanTransportError> {
    let config = super::native::identity::load().map_err(|_error| HumanTransportError)?;
    if root != config.human_socket_dir {
        return Err(HumanTransportError);
    }
    let file = super::native::platform::open_no_writers(root, false)
        .map_err(|_error| HumanTransportError)?;
    let m = file.metadata().map_err(|_error| HumanTransportError)?;
    if m.gid() != config.human_gid {
        return Err(HumanTransportError);
    }
    private_metadata(m.is_dir(), m.uid(), m.mode(), config.provider_uid, 0o750)
}
#[cfg(target_os = "macos")]
fn private_socket(metadata: &fs::Metadata) -> Result<(), HumanTransportError> {
    let config = super::native::identity::load().map_err(|_error| HumanTransportError)?;
    if metadata.gid() != config.human_gid {
        return Err(HumanTransportError);
    }
    private_metadata(
        metadata.file_type().is_socket(),
        metadata.uid(),
        metadata.mode(),
        config.provider_uid,
        0o660,
    )
}

fn read_frame(stream: &mut UnixStream, timeout: Duration) -> Result<Vec<u8>, HumanTransportError> {
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or(HumanTransportError)?;
        match stream.set_read_timeout(Some(remaining)) {
            Ok(()) => {}
            // macOS refuses any option once both directions are shut, even with a
            // reply still unread. The value is valid (`remaining` is not zero), so
            // that is the only cause, and such a read cannot block: it returns the
            // buffered bytes, then EOF.
            Err(error)
                if cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EINVAL) => {}
            Err(_) => return Err(HumanTransportError),
        }
        let count = stream
            .read(&mut chunk)
            .map_err(|_error| HumanTransportError)?;
        if count == 0 {
            return Ok(bytes);
        }
        if count > MAX_FRAME.saturating_sub(bytes.len()) {
            return Err(HumanTransportError);
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}
fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<(), HumanTransportError> {
    if bytes.len() > MAX_FRAME {
        return Err(HumanTransportError);
    }
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or(HumanTransportError)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_error| HumanTransportError)?;
        let count = stream
            .write(remaining)
            .map_err(|_error| HumanTransportError)?;
        if count == 0 {
            return Err(HumanTransportError);
        }
        remaining = &remaining[count..];
    }
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_error| HumanTransportError)
}
fn serve_one(
    mut stream: UnixStream,
    owner: AuthenticatedHuman,
    app: &ProviderApplication,
    launcher: &dyn DirectReviewLauncher,
) {
    // macOS hands the listener's non-blocking mode to an accepted socket, and the
    // timeouts below only bound blocking calls: without this, a client whose next
    // bytes are still on their way is refused. The peer is already authenticated,
    // and a failure here drops this client only.
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let response = match read_frame(&mut stream, IO_TIMEOUT)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<HumanMessage>(&bytes).ok())
    {
        Some(HumanMessage {
            version: 1,
            command,
        }) => match command {
            HumanCommand::ImageRegister { image } => {
                match app.register_image(owner, image, &super::PlatformExecutablePreparer) {
                    Ok(image) => HumanResponse::ImageRegistered { image },
                    Err(reason) => HumanResponse::ProvisioningRejected { reason },
                }
            }
            HumanCommand::ImageList {} => match app.list_images(owner) {
                Ok(images) => HumanResponse::Images { images },
                Err(reason) => HumanResponse::ProvisioningRejected { reason },
            },
            HumanCommand::ImageShow { id } => match app.show_image(owner, &id) {
                Ok(image) => HumanResponse::Image { image },
                Err(reason) => HumanResponse::ProvisioningRejected { reason },
            },
            HumanCommand::OperationCreate { policy } => {
                match app.create_operation(owner, *policy) {
                    Ok(operation) => HumanResponse::OperationCreated { operation },
                    Err(reason) => HumanResponse::ProvisioningRejected { reason },
                }
            }
            HumanCommand::OperationList {} => match app.list_operations(owner) {
                Ok(operations) => HumanResponse::Operations { operations },
                Err(reason) => HumanResponse::ProvisioningRejected { reason },
            },
            HumanCommand::OperationShow { id } => match app.show_operation(owner, &id) {
                Ok(operation) => HumanResponse::Operation {
                    operation: Box::new(operation),
                },
                Err(reason) => HumanResponse::ProvisioningRejected { reason },
            },
            HumanCommand::Request { submission } => {
                match app.submit_direct(owner, submission, launcher) {
                    Ok(receipt) => HumanResponse::Submitted { receipt },
                    Err(reason) => HumanResponse::Rejected { reason },
                }
            }
            HumanCommand::ReconcileWrite {
                request_id,
                item_id,
            } => match app.reconcile_write(owner, &request_id, &item_id) {
                Ok(receipt) => HumanResponse::WriteReconciled { receipt },
                Err(reason) => HumanResponse::Rejected { reason },
            },
            HumanCommand::History { limit } => match app.history(owner, limit) {
                Ok(events) => HumanResponse::History { events },
                Err(reason) => HumanResponse::Rejected { reason },
            },
            HumanCommand::Status { id } => match app.direct_status(owner, &id) {
                Ok(state) => HumanResponse::Status { state },
                Err(reason) => HumanResponse::Rejected { reason },
            },
            HumanCommand::AgentPair { pairing } => match app.pair_agent(owner, pairing) {
                Ok(agent) => HumanResponse::AgentPaired { agent },
                Err(reason) => HumanResponse::Rejected { reason },
            },
            HumanCommand::AgentList {} => match app.list_agents(owner) {
                Ok(agents) => HumanResponse::Agents { agents },
                Err(reason) => HumanResponse::Rejected { reason },
            },
            HumanCommand::AgentRevoke { id } => match app.revoke_agent(owner, &id) {
                Ok(agent) => HumanResponse::AgentRevoked { agent },
                Err(reason) => HumanResponse::Rejected { reason },
            },
            HumanCommand::EnrollInvite { invitation } => {
                match app.enrollment_invite(owner, invitation) {
                    Ok(invitation) => HumanResponse::EnrollInvited { invitation },
                    Err(reason) => HumanResponse::EnrollmentRejected { reason },
                }
            }
            HumanCommand::EnrollList {} => match app.enrollment_list(owner) {
                Ok(enrollments) => HumanResponse::Enrollments { enrollments },
                Err(reason) => HumanResponse::EnrollmentRejected { reason },
            },
            HumanCommand::EnrollApprove { id, code } => {
                match app.enrollment_approve(owner, &id, &code) {
                    Ok(enrollment) => HumanResponse::Enrollment { enrollment },
                    Err(reason) => HumanResponse::EnrollmentRejected { reason },
                }
            }
            HumanCommand::EnrollCancel { id } => match app.enrollment_cancel(owner, &id) {
                Ok(enrollment) => HumanResponse::Enrollment { enrollment },
                Err(reason) => HumanResponse::EnrollmentRejected { reason },
            },
        },
        _ => HumanResponse::InvalidRequest,
    };
    let bytes = response_frame(&response);
    let _ignored = write_frame(&mut stream, &bytes);
}

// Never start a partial frame: oversized results become a fixed, bounded failure.
fn response_frame(response: &HumanResponse) -> Vec<u8> {
    serde_json::to_vec(response)
        .ok()
        .filter(|bytes| bytes.len() <= MAX_FRAME)
        .unwrap_or_else(|| br#"{"result":"unavailable"}"#.to_vec())
}

/// Validate filesystem ownership and server kernel credentials before sending input.
pub fn exchange(root: &Path, command: HumanCommand) -> Result<HumanResponse, HumanTransportError> {
    // Retain the administrative transport budget for persistence; revocation
    // does not wait for consumer programs to exit.
    let response_timeout = if matches!(&command, HumanCommand::AgentRevoke { .. }) {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(10)
    };
    private_directory(root)?;
    let path = root.join(SOCKET_NAME);
    private_socket(&fs::symlink_metadata(&path).map_err(|_error| HumanTransportError)?)?;
    let mut stream = connect_private(&path).map_err(|_error| HumanTransportError)?;
    #[cfg(target_os = "linux")]
    require_human_uid(peer_uid(&stream)?, unsafe { libc::geteuid() })?;
    #[cfg(target_os = "macos")]
    {
        let config = super::native::identity::load().map_err(|_error| HumanTransportError)?;
        require_human_uid(unsafe { libc::geteuid() }, config.operator_uid)?;
        require_human_uid(peer_uid(&stream)?, config.provider_uid)?;
    }
    let bytes = serde_json::to_vec(&HumanMessage {
        version: 1,
        command,
    })
    .map_err(|_error| HumanTransportError)?;
    write_frame(&mut stream, &bytes)?;
    serde_json::from_slice(&read_frame(&mut stream, response_timeout)?)
        .map_err(|_error| HumanTransportError)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::access::{ports::*, provider::Provider};
    use crate::adapters::session::MonotonicClock;
    use std::sync::atomic::AtomicUsize;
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
            panic!("transport must not resolve credentials")
        }
    }
    struct Launcher(AtomicUsize);
    impl DirectReviewLauncher for Launcher {
        fn launch(&self, _: &str) -> Result<(), DirectRequestError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    fn private_temp() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }
    fn raw_exchange(root: &Path, bytes: &[u8]) -> HumanResponse {
        let mut client = connect_private(&root.join(SOCKET_NAME)).unwrap();
        write_frame(&mut client, bytes).unwrap();
        serde_json::from_slice(&read_frame(&mut client, Duration::from_secs(10)).unwrap()).unwrap()
    }
    #[test]
    fn agent_revoke_exchange_waits_beyond_the_ordinary_response_timeout() {
        // Keep this long-lived socket exchange out of the parallel fixture
        // process, just like the descriptor regressions below. The wrapper is
        // never ignored: it requires the complete child assertion to pass.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "adapters::human_socket::tests::isolated_delayed_revocation_fixture",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated delayed revocation failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[test]
    #[ignore = "invoked by the ordinary delayed-revocation regression wrapper"]
    fn isolated_delayed_revocation_fixture() {
        use crate::access::{RequestId, agent_binding::AgentBindingStatus};
        let directory = private_temp();
        let path = directory.path().join(SOCKET_NAME);
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let expected = AgentBindingView {
            id: RequestId::new_random().unwrap().as_str().into(),
            label: "delayed-revocation".into(),
            fingerprint: "a".repeat(64),
            uid: 41001,
            gid: 42001,
            status: AgentBindingStatus::Revoked,
        };
        let response = expected.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request: HumanMessage =
                serde_json::from_slice(&read_frame(&mut stream, Duration::from_secs(5)).unwrap())
                    .unwrap();
            assert_eq!(request.version, 1);
            assert!(
                matches!(request.command, HumanCommand::AgentRevoke { id } if id == response.id)
            );
            // Deliberately cross the former ten-second exchange deadline using
            // a valid response, so parse failure cannot masquerade as timeout.
            std::thread::sleep(Duration::from_secs(11));
            // This fixture tests the client's long response deadline, not the
            // production writer's short budget. Preserve raw I/O errors and
            // close the stream for EOF after sending the valid synthetic frame.
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            stream.write_all(
                &serde_json::to_vec(&HumanResponse::AgentRevoked { agent: response }).unwrap(),
            )
        });
        let started = Instant::now();
        let response = exchange(
            directory.path(),
            HumanCommand::AgentRevoke {
                id: expected.id.clone(),
            },
        );
        let exchange_elapsed = started.elapsed();
        let server_result = server.join().expect("delayed-response fixture panicked");
        assert!(
            server_result.is_ok() && response.is_ok(),
            "delayed response failed after {exchange_elapsed:?}: server={server_result:?}, client={response:?}"
        );
        let HumanResponse::AgentRevoked { agent } = response.unwrap() else {
            panic!("expected delayed revocation response")
        };
        assert_eq!(agent, expected);
        assert_eq!(agent.status, AgentBindingStatus::Revoked);
    }
    #[test]
    fn locked_socket_agent_administration_is_closed_redacted_and_durable() {
        use crate::access::{agent_binding::AgentBindingStatus, encode_public_key};
        let directory = private_temp();
        let root = directory.path().join("provider");
        let app = Arc::new(
            ProviderApplication::new(
                Provider::start(&root).unwrap(),
                Box::new(Backend),
                Box::<MonotonicClock>::default(),
            )
            .unwrap(),
        );
        let socket = HumanSocket::bind(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let launcher = Arc::new(Launcher(AtomicUsize::new(0)));
        let worker = {
            let (app, stop, launcher) = (app.clone(), stop.clone(), launcher.clone());
            std::thread::spawn(move || socket.serve(app, launcher, stop))
        };
        assert!(
            matches!(exchange(&root, HumanCommand::AgentList {}).unwrap(),
            HumanResponse::Agents { agents } if agents.is_empty())
        );
        let uid = if unsafe { libc::geteuid() } == 42001 {
            42002
        } else {
            42001
        };
        let pairing = AgentPairing {
            label: "restricted-builder".into(),
            public_key: encode_public_key(
                &ed25519_dalek::SigningKey::from_bytes(&[41; 32]).verifying_key(),
            ),
            uid,
            gid: 42003,
        };
        let before = fs::read(root.join("provider-state.json")).unwrap();
        let valid =
            serde_json::json!({"version":1,"command":{"kind":"agent_pair","pairing":pairing}});
        let mut inputs = vec![
            serde_json::json!({"version":1,"command":{"kind":"agent_list","uid":uid}}),
            serde_json::json!({"version":1,"command":{"kind":"agent_revoke","id":"sentinel","label":"sentinel"}}),
        ];
        for field in ["fingerprint", "private_key", "status", "id"] {
            let mut input = valid.clone();
            input["command"]["pairing"][field] = "private-input-sentinel".into();
            inputs.push(input);
        }
        for input in inputs {
            assert!(matches!(
                raw_exchange(&root, &serde_json::to_vec(&input).unwrap()),
                HumanResponse::InvalidRequest
            ));
        }
        let mut invalid = pairing.clone();
        invalid.public_key = "private-input-sentinel".into();
        let rejected = exchange(&root, HumanCommand::AgentPair { pairing: invalid }).unwrap();
        assert!(matches!(rejected, HumanResponse::Rejected { .. }));
        assert!(
            !serde_json::to_string(&rejected)
                .unwrap()
                .contains("private-input-sentinel")
        );
        assert_eq!(fs::read(root.join("provider-state.json")).unwrap(), before);
        let paired = exchange(
            &root,
            HumanCommand::AgentPair {
                pairing: pairing.clone(),
            },
        )
        .unwrap();
        let encoded = serde_json::to_value(&paired).unwrap();
        assert_eq!(encoded["agent"].as_object().unwrap().len(), 6);
        assert!(!encoded.to_string().contains(&pairing.public_key));
        let HumanResponse::AgentPaired { agent: old } = paired else {
            panic!("pair failed")
        };
        assert_eq!(old.label, pairing.label);
        assert_eq!(
            (old.uid, old.gid, old.status),
            (uid, 42003, AgentBindingStatus::Enabled)
        );
        assert!(
            matches!(exchange(&root, HumanCommand::AgentList {}).unwrap(),
            HumanResponse::Agents { agents } if agents == vec![old.clone()])
        );
        let revoked = exchange(&root, HumanCommand::AgentRevoke { id: old.id.clone() }).unwrap();
        let HumanResponse::AgentRevoked { agent: revoked } = revoked else {
            panic!("revoke failed")
        };
        assert_eq!(revoked.status, AgentBindingStatus::Revoked);
        assert_eq!(revoked.id, old.id);
        let mut replacement = pairing.clone();
        replacement.public_key =
            encode_public_key(&ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key());
        let HumanResponse::AgentPaired { agent: replacement } = exchange(
            &root,
            HumanCommand::AgentPair {
                pairing: replacement,
            },
        )
        .unwrap() else {
            panic!("replacement failed")
        };
        assert_ne!(replacement.id, old.id);
        assert!(
            matches!(exchange(&root, HumanCommand::AgentRevoke { id: old.id }).unwrap(),
            HumanResponse::AgentRevoked { agent } if agent == revoked)
        );
        let HumanResponse::Agents { agents } = exchange(&root, HumanCommand::AgentList {}).unwrap()
        else {
            panic!("list failed")
        };
        assert_eq!(agents.len(), 2);
        assert!(agents.contains(&revoked) && agents.contains(&replacement));
        assert_eq!(launcher.0.load(Ordering::Relaxed), 0);
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        drop(app);
        let restarted = ProviderApplication::new(
            Provider::start(&root).unwrap(),
            Box::new(Backend),
            Box::<MonotonicClock>::default(),
        )
        .unwrap();
        assert_eq!(
            restarted
                .list_agents(AuthenticatedHuman::from_peer_uid(unsafe {
                    libc::geteuid()
                }))
                .unwrap(),
            agents
        );
    }
    /// Admits every joiner and never commits: enough to reach the joined state.
    struct AdmitAll;
    impl crate::access::enrollment::book::EnrollmentHooks for AdmitAll {
        fn admissible(
            &mut self,
            _: &crate::access::enrollment::EnrolleeKind,
            _: &crate::access::enrollment::book::Joiner,
        ) -> Result<bool, crate::access::enrollment::FailureReason> {
            Ok(true)
        }
        fn commit(
            &mut self,
            _: &crate::access::enrollment::EnrolleeKind,
            _: &crate::access::enrollment::book::Joiner,
            _: u32,
        ) -> Result<
            crate::access::enrollment::EnrolledIdentity,
            crate::access::enrollment::FailureReason,
        > {
            Err(crate::access::enrollment::FailureReason::Unavailable)
        }
    }
    #[test]
    fn enrollment_commands_are_closed_owner_only_and_forget_secrets_on_restart() {
        use crate::access::enrollment::{
            EnrolleeKind, EnrollmentState, HumanEnrollmentError, InvitationRequest, Party,
        };
        let directory = private_temp();
        let root = directory.path().join("provider");
        let app = Arc::new(
            ProviderApplication::new(
                Provider::start(&root).unwrap(),
                Box::new(Backend),
                Box::<MonotonicClock>::default(),
            )
            .unwrap(),
        );
        let socket = HumanSocket::bind(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let launcher = Arc::new(Launcher(AtomicUsize::new(0)));
        let worker = {
            let (app, stop, launcher) = (app.clone(), stop.clone(), launcher.clone());
            std::thread::spawn(move || socket.serve(app, launcher, stop))
        };
        let before = fs::read(root.join("provider-state.json")).unwrap();
        for input in [
            serde_json::json!({"version":1,"command":{"kind":"enroll_list","id":"x"}}),
            serde_json::json!({"version":1,"command":{"kind":"enroll_invite","invitation":{"kind":{"role":"companion","label":"x","administrator":true}}}}),
            serde_json::json!({"version":1,"command":{"kind":"enroll_approve","id":"x"}}),
        ] {
            assert!(matches!(
                raw_exchange(&root, &serde_json::to_vec(&input).unwrap()),
                HumanResponse::InvalidRequest
            ));
        }
        let invited = exchange(
            &root,
            HumanCommand::EnrollInvite {
                invitation: InvitationRequest {
                    kind: EnrolleeKind::Companion {
                        label: "Studio Mac".into(),
                    },
                    ttl_seconds: Some(120),
                },
            },
        )
        .unwrap();
        let HumanResponse::EnrollInvited { invitation } = invited else {
            panic!("invite failed")
        };
        assert!(invitation.invitation_code.starts_with("vwe1."));
        let secret = invitation
            .invitation_code
            .rsplit('.')
            .next()
            .unwrap()
            .to_owned();
        let listed = exchange(&root, HumanCommand::EnrollList {}).unwrap();
        assert!(!serde_json::to_string(&listed).unwrap().contains(&secret));
        let HumanResponse::Enrollments { enrollments } = listed else {
            panic!("list failed")
        };
        assert_eq!(enrollments.len(), 1);
        assert_eq!(enrollments[0].state, EnrollmentState::AwaitingJoin {});
        assert!(matches!(
            exchange(
                &root,
                HumanCommand::EnrollApprove {
                    id: invitation.id.clone(),
                    code: "1234-5678".into()
                }
            )
            .unwrap(),
            HumanResponse::EnrollmentRejected {
                reason: HumanEnrollmentError::AwaitingPeer
            }
        ));
        // Once a device joined, the owner still never sees the comparison
        // code here: it is read on the device and typed into `approve`.
        let (device, provider) = ("d".repeat(64), "e".repeat(64));
        let attempt = crate::access::enrollment::joiner::JoinAttempt::companion(
            crate::access::enrollment::joiner::InvitationCode::parse(&invitation.invitation_code)
                .unwrap(),
            &device,
            &provider,
            [6; 32],
        )
        .unwrap();
        let reply = app.enrollment_companion_message(
            &device,
            &crate::access::enrollment::unhex32(&provider).unwrap(),
            attempt.request(),
            &mut AdmitAll,
        );
        let session = attempt.accept(&reply).unwrap();
        let listed =
            serde_json::to_string(&exchange(&root, HumanCommand::EnrollList {}).unwrap()).unwrap();
        assert!(listed.contains("awaiting_approvals"), "{listed}");
        assert!(!listed.contains(&session.comparison_code));
        assert!(!listed.contains(&session.comparison_code.replace('-', "")));
        let HumanResponse::Enrollment { enrollment } = exchange(
            &root,
            HumanCommand::EnrollCancel {
                id: invitation.id.clone(),
            },
        )
        .unwrap() else {
            panic!("cancel failed")
        };
        assert_eq!(
            enrollment.state,
            EnrollmentState::Cancelled {
                by: Party::Provider
            }
        );
        // Enrollment state is memory-only: nothing durable changed.
        assert_eq!(fs::read(root.join("provider-state.json")).unwrap(), before);
        assert_eq!(launcher.0.load(Ordering::Relaxed), 0);
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        drop(app);
        let restarted = ProviderApplication::new(
            Provider::start(&root).unwrap(),
            Box::new(Backend),
            Box::<MonotonicClock>::default(),
        )
        .unwrap();
        let owner = AuthenticatedHuman::from_peer_uid(unsafe { libc::geteuid() });
        assert!(restarted.enrollment_list(owner).unwrap().is_empty());
    }
    #[test]
    fn actual_socket_authenticates_kernel_peer_rejects_input_and_cleans_up() {
        let directory = private_temp();
        let root = directory.path().join("provider");
        let app = Arc::new(
            ProviderApplication::new(
                Provider::start(&root).unwrap(),
                Box::new(Backend),
                Box::<MonotonicClock>::default(),
            )
            .unwrap(),
        );
        let before = fs::read(root.join("provider-state.json")).unwrap();
        let socket = HumanSocket::bind(&root).unwrap();
        assert_eq!(
            fs::metadata(root.join(SOCKET_NAME)).unwrap().mode() & 0o777,
            0o600
        );
        let launcher = Arc::new(Launcher(AtomicUsize::new(0)));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let app = app.clone();
            let launcher = launcher.clone();
            let stop = stop.clone();
            std::thread::spawn(move || socket.serve(app, launcher, stop))
        };
        let response = exchange(
            &root,
            HumanCommand::Request {
                submission: DirectSubmission {
                    operation: "deploy".into(),
                    revision: None,
                    values: vec!["private-input-sentinel".into()],
                },
            },
        )
        .unwrap();
        assert!(matches!(
            response,
            HumanResponse::Rejected {
                reason: DirectRequestError::Locked
            }
        ));
        for limit in [None, Some(1), Some(200)] {
            assert!(matches!(
                exchange(&root, HumanCommand::History { limit }).unwrap(),
                HumanResponse::History { events } if events.is_empty()
            ));
        }
        for limit in [0, 201, u32::MAX] {
            assert!(matches!(
                exchange(&root, HumanCommand::History { limit: Some(limit) }).unwrap(),
                HumanResponse::Rejected {
                    reason: DirectRequestError::InvalidRequest
                }
            ));
        }
        for input in [
            r#"{"version":1,"command":{"kind":"image_list","id":"sentinel-secret"}}"#,
            r#"{"version":1,"command":{"kind":"operation_list","id":"sentinel-secret"}}"#,
            r#"{"version":1,"command":{"kind":"image_register","image":{"id":"sentinel-secret","profile":"unsupported"}}}"#,
            r#"{"version":1,"command":{"kind":"operation_create","policy":{"password":"sentinel-secret"}}}"#,
            r#"{"version":1,"command":{"kind":"history","limit":4294967296}}"#,
            r#"{"version":1,"command":{"kind":"history","limit":-1}}"#,
            r#"{"version":1,"command":{"kind":"history","limit":"private-input-sentinel"}}"#,
            r#"{"version":1,"command":{"kind":"history","uid":0}}"#,
            r#"{"version":2,"command":{"kind":"status","id":"sentinel"}}"#,
            r#"{"version":1,"uid":0,"command":{"kind":"status","id":"sentinel"}}"#,
            r#"{"version":1,"command":{"kind":"status","id":"sentinel","time":0}}"#,
            r#"{"version":1,"command":{"kind":"request","submission":{"operation":"deploy","revision":null,"values":[],"expires_at":999}}}"#,
            r#"{"version":1,"command":{"kind":"request","submission":{"operation":"deploy","revision":null,"values":[],"owner":"sentinel"}}}"#,
            "private-input-sentinel",
        ] {
            let response = raw_exchange(&root, input.as_bytes());
            assert!(matches!(response, HumanResponse::InvalidRequest));
            assert!(
                !serde_json::to_string(&response)
                    .unwrap()
                    .contains("sentinel")
            );
        }
        assert_eq!(launcher.0.load(Ordering::Relaxed), 0);
        assert_eq!(fs::read(root.join("provider-state.json")).unwrap(), before);
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert!(!root.join(SOCKET_NAME).exists());
    }
    #[test]
    fn history_frames_fail_closed_before_writing_oversized_output() {
        use crate::access::history::{HistoryEvent, HistoryOutcome, RequesterSnapshot};
        let event = HistoryEvent {
            create: None,
            update: None,
            write_receipt: None,
            ssh: None,
            version: 1,
            request_id: "a".repeat(64),
            operation: "deploy".into(),
            requester: RequesterSnapshot::Human {
                uid: 1000,
                label: "x".repeat(2_097_152),
            },
            policy_revision: "b".repeat(64),
            credentials: vec![],
            created_at_unix_seconds: 1,
            expires_at_unix_seconds: 2,
            at_unix_seconds: Some(1),
            ordinal: 0,
            outcome: HistoryOutcome::Submitted,
            status: Some(DirectStatus::Pending),
            approval: None,
        };
        assert_eq!(
            response_frame(&HumanResponse::History {
                events: vec![event]
            }),
            br#"{"result":"unavailable"}"#
        );
        assert_eq!(
            response_frame(&HumanResponse::History { events: vec![] }),
            br#"{"result":"history","events":[]}"#
        );
    }
    #[test]
    fn private_boundary_rejects_unsafe_root_socket_symlink_and_active_listener() {
        let directory = private_temp();
        let socket = HumanSocket::bind(directory.path()).unwrap();
        assert!(HumanSocket::bind(directory.path()).is_err());
        let (client, server) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&client).unwrap(), unsafe { libc::geteuid() });
        assert!(authenticate_peer(&server).is_ok());
        fs::set_permissions(
            directory.path().join(SOCKET_NAME),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert!(
            exchange(
                directory.path(),
                HumanCommand::Status {
                    id: "sentinel".into()
                }
            )
            .is_err()
        );
        drop(socket);
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(HumanSocket::bind(directory.path()).is_err());
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("missing", directory.path().join(SOCKET_NAME)).unwrap();
        assert!(HumanSocket::bind(directory.path()).is_err());
    }
    #[test]
    fn full_live_listener_backlog_is_not_recovered_as_a_stale_socket() {
        let directory = private_temp();
        let path = directory.path().join(SOCKET_NAME);
        let socket = HumanSocket::bind(directory.path()).unwrap();
        // A small real kernel backlog makes saturation bounded and deterministic.
        assert_eq!(unsafe { libc::listen(socket.listener.as_raw_fd(), 1) }, 0);
        let before = fs::symlink_metadata(&path).unwrap();
        let fallback_listener = socket.listener.try_clone().unwrap();
        let (release, wait) = std::sync::mpsc::channel();
        let fallback = std::thread::spawn(move || {
            // A broken nonblocking flag must fail this test, not hang its process.
            if wait.recv_timeout(Duration::from_secs(10))
                != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                return;
            }
            loop {
                match wait.try_recv() {
                    Ok(()) | Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                }
                let _ignored = fallback_listener.accept();
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let mut clients = Vec::new();
        loop {
            match connect_private(&path) {
                Ok(client) => {
                    clients.push(client);
                    assert!(clients.len() < 16, "listener backlog did not saturate");
                }
                Err(error) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                    break;
                }
            }
        }
        // All ownership, type and mode checks pass. Only the non-refused connect
        // error must stop recovery, before either unlinking or rebinding the path.
        assert!(HumanSocket::bind(directory.path()).is_err());
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        let (_accepted, _) = socket.listener.accept().unwrap();
        assert!(connect_private(&path).is_ok());
        release.send(()).unwrap();
        fallback.join().unwrap();
    }
    #[test]
    fn descriptor_exhaustion_and_valid_zero_are_isolated_in_child_processes() {
        for case in ["exhausted", "zero"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "adapters::human_socket::tests::isolated_descriptor_fixture",
                    "--ignored",
                    "--nocapture",
                ])
                .env("VW_TEST_SOCKET_DESCRIPTOR_CASE", case)
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "descriptor case {case} failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    #[test]
    #[ignore = "isolated process fixture invoked by descriptor regression wrapper"]
    fn isolated_descriptor_fixture() {
        match std::env::var("VW_TEST_SOCKET_DESCRIPTOR_CASE")
            .unwrap()
            .as_str()
        {
            "exhausted" => {
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
                assert_eq!(
                    connect_private(Path::new("/unused-synthetic-socket"))
                        .unwrap_err()
                        .raw_os_error(),
                    Some(libc::EMFILE)
                );
            }
            "zero" => {
                let directory = private_temp();
                let socket = HumanSocket::bind(directory.path()).unwrap();
                assert_eq!(unsafe { libc::close(libc::STDIN_FILENO) }, 0);
                let stream = connect_private(&socket.path).unwrap();
                assert_eq!(stream.as_raw_fd(), 0);
                assert_eq!(peer_uid(&stream).unwrap(), unsafe { libc::geteuid() });
            }
            _ => panic!("unknown isolated descriptor case"),
        }
    }
    #[test]
    fn connected_transport_descriptor_remains_close_on_exec() {
        let directory = private_temp();
        let socket = HumanSocket::bind(directory.path()).unwrap();
        let client = connect_private(&socket.path).unwrap();
        let flags = unsafe { libc::fcntl(client.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
    #[test]
    fn empty_and_embedded_nul_paths_fail_before_connecting_a_valid_prefix() {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            connect_private(Path::new("")).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        let directory = private_temp();
        let socket = HumanSocket::bind(directory.path()).unwrap();
        let mut bytes = socket.path.as_os_str().as_bytes().to_vec();
        bytes.extend_from_slice(b"\0ignored-suffix");
        let path = PathBuf::from(std::ffi::OsString::from_vec(bytes));
        assert_eq!(
            connect_private(&path).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            socket.listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn oversized_path_is_rejected_before_kernel_truncation_can_connect() {
        // Linux can bind a full 108-byte sockaddr path. Rust's connector contract
        // reserves a trailing NUL; a skipped length check would silently connect
        // to this valid truncated prefix instead of rejecting the longer input.
        let directory = private_temp();
        let prefix = format!("{}/", directory.path().display());
        let name = format!("{}{}", prefix, "x".repeat(108 - prefix.len()));
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        assert_eq!(address.sun_path.len(), 108);
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (destination, source) in address.sun_path.iter_mut().zip(name.as_bytes()) {
            *destination = *source as libc::c_char;
        }
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);
        let listener = unsafe { UnixListener::from_raw_fd(fd) };
        assert_eq!(
            unsafe {
                libc::bind(
                    listener.as_raw_fd(),
                    (&address as *const libc::sockaddr_un).cast(),
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                )
            },
            0
        );
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
        listener.set_nonblocking(true).unwrap();
        for name in [name.clone(), format!("{name}extra")] {
            assert_eq!(
                connect_private(Path::new(&name)).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    fn wait_finished(worker: &std::thread::JoinHandle<()>) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !worker.is_finished() {
            assert!(Instant::now() < deadline, "worker did not finish");
            std::thread::yield_now();
        }
    }
    #[test]
    fn finished_successful_workers_release_capacity_without_failure() {
        let mut workers: Vec<_> = (0..24).map(|_| std::thread::spawn(|| {})).collect();
        for worker in &workers {
            wait_finished(worker);
        }
        assert!(!reap_finished_workers(&mut workers));
        assert!(workers.is_empty());
        assert!(!reap_finished_workers(&mut workers));
    }
    #[test]
    fn any_panicked_worker_is_reported_while_running_workers_remain() {
        for failures in [1, 2] {
            let (release, wait) = std::sync::mpsc::channel();
            // Bound even a mutant that mistakenly joins the live worker; a timeout
            // lets that mutation finish and fail an assertion rather than hang.
            let running = std::thread::spawn(move || {
                let _ignored = wait.recv_timeout(Duration::from_secs(10));
            });
            let successful = std::thread::spawn(|| {});
            wait_finished(&successful);
            let mut workers = vec![running, successful];
            for _ in 0..failures {
                let failed = std::thread::spawn(|| panic!("synthetic worker failure"));
                wait_finished(&failed);
                workers.push(failed);
            }
            // Reverse traversal joins the panics before a success. Neither a later
            // success nor a second panic may erase an earlier failure.
            assert!(reap_finished_workers(&mut workers));
            assert_eq!(workers.len(), 1);
            assert!(!workers[0].is_finished());
            assert!(!reap_finished_workers(&mut workers));
            release.send(()).unwrap();
            wait_finished(&workers[0]);
            assert!(!reap_finished_workers(&mut workers));
            assert!(workers.is_empty());
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn peer_credentials_require_success_and_complete_structure_independently() {
        let complete = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        for uid in [0, 1, 4242, u32::MAX] {
            assert_eq!(validated_peer_uid(0, complete, uid), Ok(uid));
            assert!(validated_peer_uid(-1, complete, uid).is_err());
            assert!(validated_peer_uid(1, complete, uid).is_err());
            for incomplete in [0, complete - 1, complete + 1] {
                assert!(validated_peer_uid(0, incomplete, uid).is_err());
            }
        }
    }
    #[test]
    fn only_an_empty_nonblocking_accept_backlog_is_retryable() {
        use std::io::{Error, ErrorKind};
        assert!(
            accepted_connection(Err(Error::from(ErrorKind::WouldBlock)))
                .unwrap()
                .is_none()
        );
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::Interrupted,
            ErrorKind::ConnectionAborted,
            ErrorKind::InvalidInput,
            ErrorKind::Other,
        ] {
            assert!(accepted_connection(Err(Error::from(kind))).is_err());
        }
        let (client, server) = UnixStream::pair().unwrap();
        let address = server.peer_addr().unwrap();
        let returned = accepted_connection(Ok((server, address))).unwrap().unwrap();
        assert_eq!(peer_uid(&returned).unwrap(), peer_uid(&client).unwrap());
    }
    #[test]
    fn socket_lookup_allows_only_missing_and_rejects_other_errors_before_bind() {
        use std::io::{Error, ErrorKind};
        assert!(
            existing_socket_metadata(Err(Error::from(ErrorKind::NotFound)))
                .unwrap()
                .is_none()
        );
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
            ErrorKind::InvalidInput,
            ErrorKind::Other,
        ] {
            assert!(existing_socket_metadata(Err(Error::from(kind))).is_err());
        }
        // Successful lookup is preserved for the subsequent independent socket
        // ownership/type/mode checks; this classifier does not confer authority.
        let directory = private_temp();
        let original = fs::symlink_metadata(directory.path()).unwrap();
        let returned = existing_socket_metadata(Ok(original.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(
            (returned.dev(), returned.ino()),
            (original.dev(), original.ino())
        );
    }
    #[test]
    fn stale_socket_rebinds_and_drop_preserves_replacement_inode() {
        let directory = private_temp();
        let path = directory.path().join(SOCKET_NAME);
        let stale = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        drop(stale);
        let socket = HumanSocket::bind(directory.path()).unwrap();
        fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(socket);
        assert!(path.exists());
        drop(replacement);
    }
    #[test]
    fn frames_require_eof_reject_oversize_and_bound_slow_input_time() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(b"{}").unwrap();
        let start = Instant::now();
        assert!(read_frame(&mut server, Duration::from_millis(30)).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let _ignored = client.write_all(&vec![b'x'; MAX_FRAME + 1]);
        });
        assert!(read_frame(&mut server, IO_TIMEOUT).is_err());
        drop(server);
        writer.join().unwrap();
        let (mut client, _) = UnixStream::pair().unwrap();
        assert!(write_frame(&mut client, &vec![0; MAX_FRAME + 1]).is_err());
    }
    #[test]
    fn client_allows_desktop_handoff_longer_than_hostile_input_deadline() {
        let directory = private_temp();
        let socket = HumanSocket::bind(directory.path()).unwrap();
        let root = directory.path().to_owned();
        let client = std::thread::spawn(move || {
            exchange(
                &root,
                HumanCommand::Status {
                    id: "opaque".into(),
                },
            )
        });
        let accept_deadline = Instant::now() + Duration::from_secs(10);
        let mut server = loop {
            assert!(
                Instant::now() < accept_deadline,
                "client failed to connect before deadline"
            );
            match socket.listener.accept() {
                Ok((server, _)) => break server,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        read_frame(&mut server, IO_TIMEOUT).unwrap();
        std::thread::sleep(IO_TIMEOUT + Duration::from_millis(100));
        write_frame(
            &mut server,
            br#"{"result":"status","state":{"status":"pending"}}"#,
        )
        .unwrap();
        assert!(matches!(
            client.join().unwrap().unwrap(),
            HumanResponse::Status {
                state: DirectStatus::Pending
            }
        ));
    }
    #[test]
    fn uid_and_private_metadata_reject_each_independent_wrong_condition() {
        assert!(require_human_uid(1000, 1000).is_ok());
        assert!(require_human_uid(1001, 1000).is_err());
        assert!(require_human_uid(0, 1000).is_err());
        assert!(require_human_uid(1000, 0).is_err());
        for permissions in [0o600, 0o700] {
            assert!(
                private_metadata(true, 1000, 0o100000 | permissions, 1000, permissions).is_ok()
            );
            assert!(private_metadata(false, 1000, permissions, 1000, permissions).is_err());
            assert!(private_metadata(true, 1001, permissions, 1000, permissions).is_err());
            assert!(private_metadata(true, 1000, permissions | 0o040, 1000, permissions).is_err());
            assert!(private_metadata(true, 1000, permissions | 0o004, 1000, permissions).is_err());
            assert!(private_metadata(true, 1000, permissions ^ 0o200, 1000, permissions).is_err());
        }
        let dir = private_temp();
        let real = dir.path().join("private");
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let linked = dir.path().join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        assert!(private_directory(&real).is_ok());
        assert!(private_directory(&linked).is_err());
        let ordinary = dir.path().join("ordinary");
        fs::write(&ordinary, b"").unwrap();
        fs::set_permissions(&ordinary, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(private_socket(&fs::symlink_metadata(ordinary).unwrap()).is_err());
    }
    #[test]
    fn literal_two_mebibyte_frame_boundary_is_independent_of_production_constant() {
        for size in [2_097_152, 2_097_153] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let writer = std::thread::spawn(move || {
                let _ignored = client.write_all(&vec![b'x'; size]);
            });
            let result = read_frame(&mut server, Duration::from_secs(5));
            drop(server);
            writer.join().unwrap();
            if size == 2_097_152 {
                assert_eq!(result.unwrap(), vec![b'x'; 2_097_152]);
            } else {
                assert!(result.is_err());
            }
        }
        for size in [2_097_152, 2_097_153] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let reader = std::thread::spawn(move || {
                server
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut bytes = Vec::new();
                server.read_to_end(&mut bytes).unwrap();
                bytes
            });
            let result = write_frame(&mut client, &vec![b'x'; size]);
            drop(client);
            let bytes = reader.join().unwrap();
            if size == 2_097_152 {
                assert!(result.is_ok());
                assert_eq!(bytes, vec![b'x'; 2_097_152]);
            } else {
                assert!(result.is_err());
                assert!(bytes.is_empty());
            }
        }
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn sixteen_admitted_socket_workers_reject_excess_then_recover_capacity() {
        let directory = private_temp();
        let root = directory.path().join("provider");
        let app = Arc::new(
            ProviderApplication::new(
                Provider::start(&root).unwrap(),
                Box::new(Backend),
                Box::<MonotonicClock>::default(),
            )
            .unwrap(),
        );
        let socket = HumanSocket::bind(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let (app, stop) = (app.clone(), stop.clone());
            std::thread::spawn(move || {
                socket.serve(app, Arc::new(Launcher(AtomicUsize::new(0))), stop)
            })
        };
        let mut held = Vec::new();
        for _ in 0..16 {
            let mut stream = connect_private(&root.join(SOCKET_NAME)).unwrap();
            stream.write_all(b"{").unwrap();
            // On a Unix stream, TIOCOUTQ reaches zero when the peer consumes our
            // prefix. This synchronizes with the real admitted parsing worker;
            // withholding EOF then keeps that worker inside its bounded read.
            let limit = Instant::now() + Duration::from_secs(1);
            loop {
                let mut pending: libc::c_int = -1;
                assert_eq!(
                    unsafe { libc::ioctl(stream.as_raw_fd(), libc::TIOCOUTQ, &mut pending) },
                    0
                );
                if pending == 0 {
                    break;
                }
                assert!(Instant::now() < limit, "worker did not consume prefix");
                std::thread::yield_now();
            }
            stream.set_nonblocking(true).unwrap();
            let mut byte = [0];
            assert!(
                matches!(stream.read(&mut byte),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock)
            );
            stream.set_nonblocking(false).unwrap();
            held.push(stream);
        }
        let mut excess = connect_private(&root.join(SOCKET_NAME)).unwrap();
        excess
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        let mut byte = [0];
        let rejected = match excess.read(&mut byte) {
            Ok(0) => true,
            Err(error) => error.kind() == std::io::ErrorKind::ConnectionReset,
            _ => false,
        };
        for stream in &held {
            stream.shutdown(Shutdown::Write).unwrap();
        }
        for mut stream in held {
            let bytes = read_frame(&mut stream, Duration::from_secs(2)).unwrap();
            assert!(matches!(
                serde_json::from_slice::<HumanResponse>(&bytes).unwrap(),
                HumanResponse::InvalidRequest
            ));
        }
        let limit = Instant::now() + Duration::from_secs(2);
        let recovered = loop {
            if let Ok(response) = exchange(
                &root,
                HumanCommand::Status {
                    id: "unknown".into(),
                },
            ) {
                break matches!(
                    response,
                    HumanResponse::Rejected {
                        reason: DirectRequestError::NotFound
                    }
                );
            }
            if Instant::now() >= limit {
                break false;
            }
            std::thread::yield_now();
        };
        stop.store(true, Ordering::Release);
        worker.join().unwrap().unwrap();
        assert!(
            rejected,
            "seventeenth connection must be rejected while all sixteen workers are admitted"
        );
        assert!(
            recovered,
            "released parsing capacity must accept a new request"
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod native_tests {
    use super::*;
    #[test]
    fn native_human_peer_requires_enrolled_operator_and_provider_endpoint() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), fs::Permissions::from_mode(0o750)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        super::super::native::identity::TEST_IDENTITIES.with(|v| {
            *v.borrow_mut() = Some(super::super::native::identity::Identities {
                provider_uid: uid,
                provider_uuid: "synthetic".into(),
                operator_uid: uid + 1,
                operator_uuid: "synthetic".into(),
                human_gid: gid,
                agent_gid: gid + 1,
                human_socket_dir: root.path().into(),
                ssh_runtime_dir: root.path().join("unused"),
            })
        });
        let socket = HumanSocket::bind(root.path()).unwrap();
        let client = connect_private(&root.path().join(SOCKET_NAME)).unwrap();
        let (server, _) = socket.listener.accept().unwrap();
        assert_eq!(peer_uid(&client).unwrap(), uid);
        assert!(authenticate_peer(&server).is_err());
        // Test-only same-user kernel primitive; production enrollment forbids this identity collision.
        super::super::native::identity::TEST_IDENTITIES
            .with(|v| v.borrow_mut().as_mut().unwrap().operator_uid = uid);
        assert_eq!(authenticate_peer(&server).unwrap().uid(), uid);
        let metadata = fs::symlink_metadata(root.path().join(SOCKET_NAME)).unwrap();
        assert!(private_socket(&metadata).is_ok());
        super::super::native::identity::TEST_IDENTITIES
            .with(|v| v.borrow_mut().as_mut().unwrap().provider_uid = uid + 1);
        assert!(private_socket(&metadata).is_err());
        assert!(private_directory(root.path()).is_err());
        super::super::native::identity::TEST_IDENTITIES.with(|v| v.borrow_mut().take());
    }
}

/// The listener's real accept path, on Linux and macOS.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod accept_tests {
    use super::*;
    use crate::adapters::paused_client::provider;
    use std::io::ErrorKind;

    struct NoReview;
    impl DirectReviewLauncher for NoReview {
        fn launch(&self, _: &str) -> Result<(), DirectRequestError> {
            panic!("a status query opens no review")
        }
    }
    /// macOS admits the installed operator, looked up on each thread that asks.
    /// Here one test user is both the operator and the provider.
    #[cfg(target_os = "macos")]
    fn enroll(root: &Path) {
        use crate::adapters::native::identity::{Identities, TEST_IDENTITIES};
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let identities = Identities {
            provider_uid: uid,
            provider_uuid: "synthetic".into(),
            operator_uid: uid,
            operator_uuid: "synthetic".into(),
            human_gid: gid,
            agent_gid: gid + 1,
            human_socket_dir: root.into(),
            ssh_runtime_dir: root.join("unused"),
        };
        TEST_IDENTITIES.with(|value| *value.borrow_mut() = Some(identities));
    }
    #[cfg(target_os = "linux")]
    fn enroll(_: &Path) {}

    /// The client's half of an exchange when the server has replied and closed
    /// before the client looks: both directions are shut and the reply is unread.
    #[test]
    fn reply_is_read_after_the_server_has_closed() {
        for reply in [&b"reply"[..], b""] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            write_frame(&mut client, b"request").unwrap();
            assert_eq!(read_frame(&mut server, IO_TIMEOUT).unwrap(), b"request");
            write_frame(&mut server, reply).unwrap();
            drop(server);
            assert_eq!(read_frame(&mut client, IO_TIMEOUT).unwrap(), reply);
        }
    }
    /// A peer that can still send is bounded by the deadline, also after it has
    /// sent a part and whichever side has finished writing.
    #[test]
    fn silent_open_peer_cannot_outlast_the_deadline() {
        for finished in [false, true] {
            let (mut peer, mut reader) = UnixStream::pair().unwrap();
            peer.write_all(b"part").unwrap();
            if finished {
                reader.shutdown(Shutdown::Write).unwrap();
            }
            let start = Instant::now();
            assert!(read_frame(&mut reader, Duration::from_millis(50)).is_err());
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    fn human_client_may_pause_in_the_middle_of_its_request() {
        let (_dir, _, app) = provider();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let mode = if cfg!(target_os = "macos") {
            0o750
        } else {
            0o700
        };
        fs::set_permissions(&root, fs::Permissions::from_mode(mode)).unwrap();
        enroll(&root);
        let socket = HumanSocket::bind(&root).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server = {
            let (root, stop) = (root.clone(), stop.clone());
            std::thread::spawn(move || {
                enroll(&root);
                socket.serve(app, Arc::new(NoReview), stop)
            })
        };
        let request = serde_json::to_vec(&HumanMessage {
            version: 1,
            command: HumanCommand::Status {
                id: "unknown".into(),
            },
        })
        .unwrap();
        let (first, rest) = request.split_at(request.len() / 2);
        let mut client = connect_private(&root.join(SOCKET_NAME)).unwrap();
        client.write_all(first).unwrap();
        // The pause is a read that must time out: a server that gives up on late
        // bytes ends it at once with its refusal.
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let paused = client.read(&mut [0]);
        assert!(
            matches!(&paused, Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
            "the server gave up during the pause: {paused:?}"
        );
        // Set once, before the server can close: macOS refuses to change the timeout
        // of a socket that both sides have shut down, even with a reply unread.
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write_frame(&mut client, rest).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        stop.store(true, Ordering::Release);
        assert!(server.join().unwrap().is_ok());
        let reply: HumanResponse = serde_json::from_slice(&reply).unwrap();
        assert!(
            matches!(
                reply,
                HumanResponse::Rejected {
                    reason: DirectRequestError::NotFound
                }
            ),
            "{reply:?}"
        );
    }
}
