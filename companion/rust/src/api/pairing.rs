//! Joining a provider on another machine (docs/companion-protocol.md, "Pairing
//! mode"). One pairing at a time; its secret stays in this process's Rust
//! memory. The platform makes the key and signs the request
//! (`setup_csr_info`, `setup_csr_assemble`) and stores what comes back. On
//! targets without the pinned transport, `pairing_begin` is `unavailable`.
//!
//! The order of a screen: `pairing_begin`, `pairing_poll` until
//! `EnrolledUnconfirmed`, ask the owner whether the provider's own console says
//! `enrolled`, `pairing_confirm`, store, `pairing_received`. If the owner says
//! no: `pairing_discard`, and nothing is stored.
use crate::pairing::invitation::Invitation;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use crate::pairing::{client::Paired, client::PairingClient, joiner, PairingError};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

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
    /// The answering provider says it enrolled this companion. It may not be the
    /// owner's: nothing here identifies it. A screen MUST ask the owner whether
    /// the provider's own console says `enrolled` before `pairing_confirm`.
    EnrolledUnconfirmed,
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
}

/// The new provider entry, released by `pairing_confirm` only. The certificates
/// are DER, already checked against the request and the pinned server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedProvider {
    pub host: String,
    pub port: u16,
    /// SHA-256 of the server leaf, lowercase hex.
    pub server_pin: String,
    pub certificate: Vec<u8>,
    pub client_ca: Vec<u8>,
    pub server_ca: Vec<u8>,
}

/// Closed codes. Only `Unreachable` and `WrongServer` can be followed by
/// another poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingFailure {
    Invitation,
    /// A code was already shown for this invitation: make a new one.
    InvitationUsed,
    Expired,
    /// This computer's clock is more than ten minutes slow: set it, then start
    /// again with a new invitation.
    Clock,
    Request,
    Unreachable,
    /// Something else answered at the provider's address. Say so, and go on.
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
struct Session {
    current: Option<Arc<Mutex<PairingClient>>>,
    /// The invitations a code was shown for. Each code is one blind guess for
    /// somebody between both ends, so no invitation gets a second one.
    shown: Vec<[u8; 16]>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Held for a moment only, never while a connection is open.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn session() -> MutexGuard<'static, Session> {
    static SESSION: Mutex<Session> = Mutex::new(Session {
        current: None,
        shown: Vec::new(),
    });
    lock(&SESSION)
}

/// Runs `call` on the current pairing. Its result is dropped when the pairing
/// was discarded or replaced meanwhile.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn with_current<T>(
    call: impl FnOnce(&mut PairingClient) -> Result<T, PairingError>,
) -> Result<T, PairingFailure> {
    let current = session().current.clone().ok_or(PairingFailure::State)?;
    let result = call(&mut lock(&current));
    if !session()
        .current
        .as_ref()
        .is_some_and(|now| Arc::ptr_eq(now, &current))
    {
        return Err(PairingFailure::State);
    }
    Ok(result?)
}

/// Starts a pairing for this DER certificate request. Opens no connection. It
/// replaces any earlier pairing, also when it fails. An invitation whose code
/// was shown is refused for as long as this process runs.
pub fn pairing_begin(invitation: String, csr: Vec<u8>) -> Result<(), PairingFailure> {
    let text = zeroize::Zeroizing::new(invitation);
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let mut session = session();
        session.current = None;
        let client = PairingClient::new(&text, csr)?;
        if session.shown.contains(&client.invitation_id()) {
            return Err(PairingFailure::InvitationUsed);
        }
        session.current = Some(Arc::new(Mutex::new(client)));
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (text, csr);
        Err(PairingFailure::Unavailable)
    }
}

/// One exchange; call it about once a second. It takes at most five seconds,
/// and as long as the system needs to look up a DNS name. The other calls of a
/// pairing wait for it, except `pairing_begin` and `pairing_discard`.
pub fn pairing_poll() -> Result<PairingProgress, PairingFailure> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let progress = with_current(|client| {
            let progress = client.poll()?;
            let id = client.invitation_id();
            let mut session = session();
            if matches!(progress, joiner::Progress::Waiting { .. }) && !session.shown.contains(&id)
            {
                session.shown.push(id);
            }
            Ok(progress)
        })?;
        Ok(progress.into())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Err(PairingFailure::Unavailable)
}

/// The owner says that the provider's own console reports this companion as
/// enrolled; never call it without asking. Releases what a provider entry
/// needs. The provider waits for `pairing_received` for 30 seconds, and the
/// enrollment holds after that too.
pub fn pairing_confirm() -> Result<PairedProvider, PairingFailure> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        with_current(PairingClient::confirm).map(Into::into)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Err(PairingFailure::Unavailable)
}

/// The certificate is stored: lets the provider stop at once. A failure here
/// changes nothing about the enrollment.
pub fn pairing_received() -> Result<(), PairingFailure> {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        with_current(PairingClient::received)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Err(PairingFailure::Unavailable)
}

/// Forgets the pairing. An exchange under way ends by itself, unheard.
pub fn pairing_discard() {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        session().current = None;
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl From<Paired> for PairedProvider {
    fn from(paired: Paired) -> Self {
        Self {
            host: paired.host,
            port: paired.port,
            server_pin: paired.server_pin,
            certificate: paired.certificates.certificate,
            client_ca: paired.certificates.client_ca,
            server_ca: paired.certificates.server_ca,
        }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl From<PairingError> for PairingFailure {
    fn from(error: PairingError) -> Self {
        match error {
            PairingError::Invitation => Self::Invitation,
            PairingError::Expired => Self::Expired,
            PairingError::Clock => Self::Clock,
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
            joiner::Progress::EnrolledUnconfirmed => out.phase = PairingPhase::EnrolledUnconfirmed,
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
