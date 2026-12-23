//! Joining a provider on another machine (docs/companion-protocol.md, "Pairing
//! mode"). One pairing at a time; its secret stays in this process's Rust
//! memory. The platform makes the key and signs the request
//! (`setup_csr_info`, `setup_csr_assemble`) and stores what comes back. On
//! targets without the pinned transport, `pairing_begin` is `unavailable`.
use crate::pairing::invitation::Invitation;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use crate::pairing::{client::PairingClient, joiner, PairingError};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// What an invitation names, to show before anything is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingInvitation {
    /// `host:port`.
    pub endpoint: String,
    pub host: String,
    pub port: u16,
    /// SHA-256 of the server leaf, lowercase hex: the new provider entry's pin.
    pub server_pin: String,
    pub expires_at_unix_seconds: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingPhase {
    /// Show the code and poll again.
    Waiting,
    /// Store the certificates, then call `pairing_received`.
    Enrolled,
    /// The provider enrolled nothing; `reason` says why.
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingEndReason {
    CodeMismatch,
    CodeNotEntered,
    DuplicateJoin,
    TooManyFailures,
    Expired,
    Cancelled,
    Unavailable,
    InvalidInvitation,
    InvalidRequest,
    AlreadyUsed,
}

/// No `Debug`: it carries the comparison code.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingProgress {
    pub phase: PairingPhase,
    /// `1234-5678`; empty unless waiting.
    pub code: String,
    /// The label the provider enrolls this companion under; empty unless waiting.
    pub label: String,
    /// 0 unless waiting.
    pub expires_in_seconds: u32,
    pub reason: Option<PairingEndReason>,
    /// DER, already checked against the request and the pinned server; empty
    /// unless enrolled.
    pub certificate: Vec<u8>,
    pub client_ca: Vec<u8>,
    pub server_ca: Vec<u8>,
}

/// Closed codes. Only `Unreachable` can be followed by another poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingFailure {
    Invitation,
    Expired,
    Request,
    Unreachable,
    WrongServer,
    Response,
    ProviderProof,
    Certificate,
    State,
    /// This build has no pairing transport.
    Unavailable,
}

/// The invitation's public part, or none for a text that is not one.
#[flutter_rust_bridge::frb(sync)]
pub fn pairing_inspect(invitation: String) -> Option<PairingInvitation> {
    let text = zeroize::Zeroizing::new(invitation);
    let invitation = Invitation::parse(&text)?;
    Some(PairingInvitation {
        endpoint: invitation.endpoint(),
        server_pin: invitation.pin_hex(),
        expires_at_unix_seconds: invitation.expires_at_unix_seconds,
        host: invitation.host,
        port: invitation.port,
    })
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn session() -> MutexGuard<'static, Option<PairingClient>> {
    static SESSION: OnceLock<Mutex<Option<PairingClient>>> = OnceLock::new();
    SESSION
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Starts a pairing, replacing any earlier one, for this DER certificate
/// request. Opens no connection.
pub fn pairing_begin(invitation: String, csr: Vec<u8>) -> Result<(), PairingFailure> {
    let text = zeroize::Zeroizing::new(invitation);
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let mut session = session();
        *session = None;
        *session = Some(PairingClient::new(&text, csr)?);
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (text, csr);
        Err(PairingFailure::Unavailable)
    }
}

/// One exchange of at most five seconds; call it about once a second.
pub fn pairing_poll() -> Result<PairingProgress, PairingFailure> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let mut session = session();
        let client = session.as_mut().ok_or(PairingFailure::State)?;
        Ok(client.poll()?.into())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Err(PairingFailure::Unavailable)
}

/// The certificate is stored: lets the provider stop at once. A failure here
/// changes nothing about the enrollment.
pub fn pairing_received() -> Result<(), PairingFailure> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let mut session = session();
        let client = session.as_mut().ok_or(PairingFailure::State)?;
        Ok(client.received()?)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Err(PairingFailure::Unavailable)
}

/// Forgets the pairing and its secret.
pub fn pairing_discard() {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        *session() = None;
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl From<PairingError> for PairingFailure {
    fn from(error: PairingError) -> Self {
        match error {
            PairingError::Invitation => Self::Invitation,
            PairingError::Expired => Self::Expired,
            PairingError::Request => Self::Request,
            PairingError::Unreachable => Self::Unreachable,
            PairingError::WrongServer => Self::WrongServer,
            PairingError::Response => Self::Response,
            PairingError::ProviderProof => Self::ProviderProof,
            PairingError::Certificate => Self::Certificate,
            PairingError::State => Self::State,
        }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl From<joiner::Progress> for PairingProgress {
    fn from(progress: joiner::Progress) -> Self {
        let mut out = Self {
            phase: PairingPhase::Waiting,
            code: String::new(),
            label: String::new(),
            expires_in_seconds: 0,
            reason: None,
            certificate: Vec::new(),
            client_ca: Vec::new(),
            server_ca: Vec::new(),
        };
        match progress {
            joiner::Progress::Waiting {
                label,
                code,
                expires_in_seconds,
            } => {
                out.label = label;
                out.code = code;
                out.expires_in_seconds = u32::try_from(expires_in_seconds).unwrap_or(u32::MAX);
            }
            joiner::Progress::Enrolled(issued) => {
                out.phase = PairingPhase::Enrolled;
                out.certificate = issued.certificate;
                out.client_ca = issued.client_ca;
                out.server_ca = issued.server_ca;
            }
            joiner::Progress::Ended(reason) => {
                out.phase = PairingPhase::Ended;
                out.reason = Some(reason.into());
            }
        }
        out
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl From<joiner::EndReason> for PairingEndReason {
    fn from(reason: joiner::EndReason) -> Self {
        use joiner::EndReason as From;
        match reason {
            From::CodeMismatch => Self::CodeMismatch,
            From::CodeNotEntered => Self::CodeNotEntered,
            From::DuplicateJoin => Self::DuplicateJoin,
            From::TooManyFailures => Self::TooManyFailures,
            From::Expired => Self::Expired,
            From::Cancelled => Self::Cancelled,
            From::Unavailable => Self::Unavailable,
            From::InvalidInvitation => Self::InvalidInvitation,
            From::InvalidRequest => Self::InvalidRequest,
            From::AlreadyUsed => Self::AlreadyUsed,
        }
    }
}
