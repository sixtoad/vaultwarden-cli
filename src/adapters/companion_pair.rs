//! `vaultwarden-accessd --companion-pair` (docs/design/linux-setup-helper.md
//! §9.3 and §15.4): pair one companion on another machine while the provider is
//! stopped. The stopped-provider lock is held from before the invitation exists
//! until the mode ends, so no provider runs beside it. The protocol is
//! `access::pairing`; this module adds the socket, the time, the console and,
//! after the owner typed the right code, `companion_issue`.
use crate::access::pairing::invitation::{Invitation, endpoint};
use crate::access::pairing::session::{Issued, PairingSession, Typed};
use crate::access::pairing::{COLLECTION_WINDOW, EndReason, MAX_SERVING};
use crate::adapters::companion_issue::{IssuedCompanion, issue_and_enroll_in, validate_label};
use crate::adapters::csr::parse_companion_csr;
use crate::adapters::provider_setup::{ProviderSetupError, StoppedState, stopped_state};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

mod connection;
pub mod console;
mod event;
mod server_identity;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests;

use connection::Shared;
use console::ConsoleInput;
pub use event::{Delivery, Outcome, PairEvent};
use server_identity::ServerIdentity;

const TICK: Duration = Duration::from_millis(25);

pub struct PairRequest {
    pub state_root: PathBuf,
    pub openssl: PathBuf,
    pub listen: SocketAddr,
    /// The address or name the companion connects to, when it is not the
    /// listening address. The provider's certificate must name it.
    pub host: Option<String>,
    pub label: String,
}

/// Only tests use other values.
#[derive(Clone, Copy)]
pub struct Limits {
    /// The mode's whole serving time.
    pub serving: Duration,
    /// The last part of it, in which only an enrollment is still collected.
    pub collection: Duration,
    /// After the certificate was sent: how long to wait for `pair_received`.
    pub after_sent: Duration,
    /// After a pairing that ended: how long the joiner can still learn why.
    pub farewell: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            serving: MAX_SERVING,
            collection: COLLECTION_WINDOW,
            after_sent: Duration::from_secs(30),
            farewell: Duration::from_secs(3),
        }
    }
}

/// Runs the mode. `emit` returns whether the event reached the console: a
/// console that is gone before the enrollment cancels the pairing.
pub fn pair(
    request: &PairRequest,
    limits: Limits,
    input: &Receiver<ConsoleInput>,
    stop: &AtomicBool,
    emit: &mut dyn FnMut(&PairEvent<'_>) -> bool,
) -> Result<Outcome, ProviderSetupError> {
    validate_label(&request.label)?;
    let host = invited_host(request.listen, request.host.as_deref())?;
    let state = stopped_state(&request.state_root)?;
    let identity = ServerIdentity::load(&state.root, &host)?;
    let failed = |message: &str| ProviderSetupError::Failed(message.into());
    let listener = TcpListener::bind(request.listen)
        .map_err(|_error| failed("cannot listen on the companion address"))?;
    listener
        .set_nonblocking(true)
        .map_err(|_error| failed("cannot listen on the companion address"))?;
    let port = listener
        .local_addr()
        .map_err(|_error| failed("cannot read the companion address"))?
        .port();

    let lifetime = limits.serving.saturating_sub(limits.collection);
    let expires_at_unix_seconds = unix_seconds() + lifetime.as_secs();
    let invitation = Invitation::new(
        identity.pin,
        random()?,
        Zeroizing::new(random()?),
        expires_at_unix_seconds,
        endpoint(&host, port),
    );
    let shown = emit(&PairEvent::Invitation {
        invitation: &invitation.encode(),
        endpoint: &endpoint(&host, port),
        server_leaf_sha256: &identity.pin_hex(),
        expires_at_unix_seconds,
        expires_in_seconds: lifetime.as_secs(),
    });
    let shared = Shared::new(
        identity.tls,
        PairingSession::new(invitation, request.label.clone(), lifetime, |csr| {
            parse_companion_csr(csr).is_ok()
        }),
    );
    let mut mode = Mode {
        limits,
        listener,
        shared,
        expires_at_unix_seconds,
        input,
        stop,
        emit,
    };
    if !shown {
        mode.end(EndReason::Cancelled);
    }
    let csr = match mode.await_code() {
        Ok(csr) => csr,
        Err(reason) => return Ok(mode.finish_unpaired(reason)),
    };
    let issued = issue(
        &state,
        request,
        &csr,
        identity.server_ca,
        identity.client_ca,
    );
    let (companion, issued) = match issued {
        Ok(issued) => issued,
        Err(error) => {
            mode.end(EndReason::Unavailable);
            mode.finish_unpaired(EndReason::Unavailable);
            return Err(error);
        }
    };
    mode.shared.session().enrolled(issued);
    // From here on the enrollment is durable, whatever happens to the console.
    (mode.emit)(&PairEvent::Enrolled {
        label: &request.label,
        fingerprint_sha256: &companion.fingerprint_sha256,
    });
    let outcome = Outcome::Paired {
        delivery: mode.collect(),
    };
    (mode.emit)(&PairEvent::Finished(outcome));
    Ok(outcome)
}

fn issue(
    state: &StoppedState,
    request: &PairRequest,
    csr: &[u8],
    server_ca: Vec<u8>,
    client_ca: Vec<u8>,
) -> Result<(IssuedCompanion, Issued), ProviderSetupError> {
    let companion = issue_and_enroll_in(state, &request.openssl, csr, &request.label)?;
    let issued = Issued {
        certificate: companion.certificate_der.clone(),
        client_ca,
        server_ca,
    };
    Ok((companion, issued))
}

struct Mode<'a> {
    limits: Limits,
    listener: TcpListener,
    shared: Shared,
    expires_at_unix_seconds: u64,
    input: &'a Receiver<ConsoleInput>,
    stop: &'a AtomicBool,
    emit: &'a mut dyn FnMut(&PairEvent<'_>) -> bool,
}

impl Mode<'_> {
    fn end(&self, reason: EndReason) {
        self.shared.session().end(reason);
    }

    /// Serves until the owner typed the right code (the request to sign) or the
    /// session ended.
    fn await_code(&mut self) -> Result<Vec<u8>, EndReason> {
        let mut announced = false;
        loop {
            self.shared.accept(&self.listener);
            // The monotonic clock may stand still while the computer sleeps, and
            // the wall clock may be set back: whichever ends first counts.
            if unix_seconds() >= self.expires_at_unix_seconds {
                self.end(EndReason::Expired);
            }
            if self.stop.load(Ordering::Acquire) {
                self.end(EndReason::Cancelled);
            }
            let now = self.shared.now();
            let (reason, expected) = {
                let mut session = self.shared.session();
                session.expire(now);
                (session.end_reason(), session.code_expected())
            };
            if let Some(reason) = reason {
                return Err(reason);
            }
            if expected && !announced {
                announced = true;
                if !(self.emit)(&PairEvent::CodeNeeded) {
                    self.end(EndReason::Cancelled);
                    continue;
                }
            }
            match self.input.try_recv() {
                Ok(ConsoleInput::Line(line)) => {
                    let typed = self.shared.session().type_code(&line, self.shared.now());
                    let shown = match typed {
                        Typed::Matched { csr } => return Ok(csr),
                        Typed::Ended => true,
                        Typed::NotExpected => (self.emit)(&PairEvent::CodeNotExpected),
                        Typed::Malformed { left } => {
                            (self.emit)(&PairEvent::CodeInvalid { tries_left: left })
                        }
                    };
                    if !shown {
                        self.end(EndReason::Cancelled);
                    }
                }
                Ok(ConsoleInput::Closed) | Err(TryRecvError::Disconnected) => {
                    self.end(EndReason::Cancelled);
                }
                Err(TryRecvError::Empty) => std::thread::sleep(TICK),
            }
        }
    }

    /// Lets the joiner learn why, for a moment, then reports the end.
    fn finish_unpaired(&mut self, reason: EndReason) -> Outcome {
        let until = self.shared.now() + self.limits.farewell;
        while self.shared.session().joined()
            && !self.shared.farewell_sent()
            && self.shared.now() < until
            && !self.stop.load(Ordering::Acquire)
        {
            self.shared.accept(&self.listener);
            std::thread::sleep(TICK);
        }
        let outcome = Outcome::NotPaired { reason };
        (self.emit)(&PairEvent::Finished(outcome));
        outcome
    }

    /// Serves the certificate until the joiner says it has it.
    fn collect(&mut self) -> Delivery {
        loop {
            self.shared.accept(&self.listener);
            if self.shared.confirmed() {
                return Delivery::Confirmed;
            }
            let (now, sent) = (self.shared.now(), self.shared.certificate_sent());
            let waited = sent.is_some_and(|at| now.saturating_sub(at) >= self.limits.after_sent);
            if waited || now >= self.limits.serving || self.stop.load(Ordering::Acquire) {
                return if sent.is_some() {
                    Delivery::Sent
                } else {
                    Delivery::None
                };
            }
            std::thread::sleep(TICK);
        }
    }
}

/// What the invitation names: `host`, or the listening address itself.
fn invited_host(listen: SocketAddr, host: Option<&str>) -> Result<String, ProviderSetupError> {
    use crate::adapters::provider_tls::private_companion_ip;
    use crate::adapters::setup_tools::well_formed_dns_name;
    let invalid = |message: &str| Err(ProviderSetupError::Invalid(message.into()));
    if !listen.ip().is_unspecified() && !private_companion_ip(&listen.ip()) {
        return invalid("the companion address must be a loopback or private address");
    }
    match host {
        None if listen.ip().is_unspecified() => invalid(
            "--companion-host is needed when listening on every address: the companion \
             must know which one to connect to",
        ),
        None => Ok(listen.ip().to_string()),
        Some(name) => match name.parse::<IpAddr>() {
            Ok(ip) if private_companion_ip(&ip) && ip.to_string() == name => Ok(name.into()),
            Err(_) if well_formed_dns_name(name) => Ok(name.into()),
            _ => invalid(
                "--companion-host must be a loopback or private address, or a lowercase DNS name",
            ),
        },
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |elapsed| elapsed.as_secs())
}

fn random<const N: usize>() -> Result<[u8; N], ProviderSetupError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|_error| ProviderSetupError::Failed("random source unavailable".into()))?;
    Ok(bytes)
}
