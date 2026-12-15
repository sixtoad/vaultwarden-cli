//! The macOS setup wizard's core API (#107 P5, design §8 and §3.10). One login
//! at a time: the client secret stays in this process's Rust memory (zeroized
//! on drop) until `setup_write_secret` writes it into the helper's pipe. The
//! platform performs each HTTPS exchange; nothing here opens a connection.
use crate::setup::{csr, login, secret_pipe};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

/// One HTTPS exchange for the platform's transport.
#[derive(Clone)]
pub struct SetupExchange {
    pub method: String,
    pub url: String,
    /// Empty when none.
    pub authorization: String,
    /// Empty for a GET.
    pub content_type: String,
    pub body: Vec<u8>,
}

/// The finished login, for the wizard's summary and `backend.install`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupAccount {
    pub server: String,
    pub email: String,
    pub kdf_iterations: u32,
    pub organizations: u32,
    /// The exact `backend.install` request object.
    pub backend_request: String,
    /// Whether the client secret is still held for `secret.store`.
    pub holds_secret: bool,
}

/// Closed refusal codes; the wizard maps them to text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupLoginError {
    Input,
    Credentials,
    Argon2,
    Kdf,
    EmailMismatch,
    Server,
    State,
    Pipe,
}

impl From<login::LoginError> for SetupLoginError {
    fn from(error: login::LoginError) -> Self {
        match error {
            login::LoginError::Input => Self::Input,
            login::LoginError::Credentials => Self::Credentials,
            login::LoginError::Argon2 => Self::Argon2,
            login::LoginError::Kdf => Self::Kdf,
            login::LoginError::EmailMismatch => Self::EmailMismatch,
            login::LoginError::Server => Self::Server,
            login::LoginError::State => Self::State,
        }
    }
}

fn session() -> &'static Mutex<Option<login::LoginSession>> {
    static SESSION: OnceLock<Mutex<Option<login::LoginSession>>> = OnceLock::new();
    SESSION.get_or_init(|| Mutex::new(None))
}

fn exchange(value: login::Exchange) -> SetupExchange {
    SetupExchange {
        method: value.method.to_owned(),
        url: value.url.clone(),
        authorization: value.authorization.as_str().to_owned(),
        content_type: value.content_type.to_owned(),
        body: value.body.to_vec(),
    }
}

fn account(session: &login::LoginSession) -> Option<SetupAccount> {
    let backend = session.backend()?;
    Some(SetupAccount {
        server: backend.server.clone(),
        email: backend.email.clone(),
        kdf_iterations: backend.kdf_iterations,
        organizations: backend.org_keys.len() as u32,
        backend_request: backend.request_json(),
        holds_secret: session.holds_secret(),
    })
}

/// Starts a login (replacing any earlier one); returns the token request.
pub fn setup_login_begin(
    server: String,
    email: String,
    client_id: String,
    client_secret: String,
) -> Result<SetupExchange, SetupLoginError> {
    let secret = Zeroizing::new(client_secret);
    let mut slot = session().lock().map_err(|_| SetupLoginError::State)?;
    *slot = None;
    let (next, request) = login::LoginSession::begin(&server, &email, &client_id, secret)?;
    *slot = Some(next);
    Ok(exchange(request))
}

/// The token reply; returns the profile request.
pub fn setup_login_token(status: u16, body: Vec<u8>) -> Result<SetupExchange, SetupLoginError> {
    let body = Zeroizing::new(body);
    let mut slot = session().lock().map_err(|_| SetupLoginError::State)?;
    let current = slot.as_mut().ok_or(SetupLoginError::State)?;
    match current.token_reply(status, &body) {
        Ok(request) => Ok(exchange(request)),
        Err(error) => {
            *slot = None;
            Err(error.into())
        }
    }
}

/// The profile reply; returns the account.
pub fn setup_login_profile(status: u16, body: Vec<u8>) -> Result<SetupAccount, SetupLoginError> {
    let mut slot = session().lock().map_err(|_| SetupLoginError::State)?;
    let current = slot.as_mut().ok_or(SetupLoginError::State)?;
    match current.profile_reply(status, &body) {
        Ok(_) => account(current).ok_or(SetupLoginError::State),
        Err(error) => {
            *slot = None;
            Err(error.into())
        }
    }
}

/// The finished login, or none.
pub fn setup_account() -> Option<SetupAccount> {
    session().lock().ok()?.as_ref().and_then(account)
}

/// Writes the client secret and a newline into `fd` (a pipe's write end the
/// platform hands over) and closes it; the Rust copy is zeroized whatever the
/// outcome. The descriptor is closed even when the call refuses.
pub fn setup_write_secret(fd: i32) -> Result<(), SetupLoginError> {
    let taken = session()
        .lock()
        .map_err(|_| SetupLoginError::State)
        .and_then(|mut slot| {
            slot.as_mut()
                .ok_or(SetupLoginError::State)
                .and_then(|s| s.take_secret().map_err(Into::into))
        });
    match taken {
        Ok(secret) => {
            secret_pipe::write_line(fd, secret.as_bytes()).map_err(|_| SetupLoginError::Pipe)
        }
        Err(error) => {
            // Never leave the descriptor open on a refusal.
            secret_pipe::close(fd);
            Err(error)
        }
    }
}

/// Forgets the login (and the secret, if still held).
pub fn setup_login_discard() {
    if let Ok(mut slot) = session().lock() {
        *slot = None;
    }
}

/// The companion's `CertificationRequestInfo` (§7.2) for its Keychain key's
/// public point (SEC1 uncompressed, 65 bytes) and its label.
pub fn setup_csr_info(public_key: Vec<u8>, label: String) -> Result<Vec<u8>, String> {
    csr::request_info(&public_key, &label).map_err(|error| format!("{error:?}"))
}

/// The DER request from the info and the Keychain key's ECDSA-SHA256 signature.
pub fn setup_csr_assemble(info: Vec<u8>, signature: Vec<u8>) -> Result<Vec<u8>, String> {
    csr::assemble(&info, &signature).map_err(|error| format!("{error:?}"))
}
