//! `vaultwarden-accessd --companion-pair` (docs/design/linux-setup-helper.md
//! §9.3 and §15.4): pair one companion on another machine while the provider is
//! stopped. The stopped-provider lock is held from before the invitation exists
//! until the mode ends, so no provider runs beside it. The protocol is
//! `access::pairing`; this module adds the socket, the time, the console and,
//! after the owner typed the right code, `companion_issue`.
use crate::access::pairing::invitation::{Invitation, endpoint};
use crate::access::pairing::session::{Issued, PairingSession, Typed};
use crate::access::pairing::{COLLECTION_WINDOW, EndReason, MAX_SERVING, MAX_UNEXPECTED_LINES};
use crate::adapters::companion_identity::has_room;
use crate::adapters::companion_issue::{IssuedCompanion, issue_and_enroll_in, validate_label};
use crate::adapters::csr::parse_companion_csr;
use crate::adapters::provider_setup::{ProviderSetupError, StoppedState, stopped_state};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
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
/// For replies that are being written when the mode is over.
const LAST_REPLIES: Duration = Duration::from_secs(2);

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
    /// A connection's TLS handshake, a part of its whole time.
    pub handshake: Duration,
    /// Unix seconds.
    pub wall_clock: fn() -> u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            serving: MAX_SERVING,
            collection: COLLECTION_WINDOW,
            after_sent: Duration::from_secs(30),
            farewell: Duration::from_secs(3),
            handshake: Duration::from_secs(3),
            wall_clock: unix_seconds,
        }
    }
}

/// Runs the mode. `emit` returns whether the event reached the console: a
/// console that is gone before the enrollment cancels the pairing. `signals`
/// counts the signals to stop: the first ends the mode in order, the second
/// also stops waiting for the joiner.
pub fn pair(
    request: &PairRequest,
    limits: Limits,
    input: &Receiver<ConsoleInput>,
    signals: &AtomicUsize,
    emit: &mut dyn FnMut(&PairEvent<'_>) -> bool,
) -> Result<Outcome, ProviderSetupError> {
    validate_label(&request.label)?;
    let host = invited_host(request.listen, request.host.as_deref())?;
    let state = stopped_state(&request.state_root)?;
    let identity = ServerIdentity::load(&state.root, &host)?;
    let failed = |message: &str| ProviderSetupError::Failed(message.into());
    match has_room(&state.root) {
        Ok(true) => {}
        Ok(false) => {
            return Err(failed(
                "the companion registry is full: it holds 64 devices, revoked ones included",
            ));
        }
        Err(_error) => return Err(failed("the companion registry is not usable")),
    }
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
    let expires_at_unix_seconds = (limits.wall_clock)().saturating_add(lifetime.as_secs());
    let invitation = Invitation::new(
        identity.pin,
        *random()?,
        random()?,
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
        limits.handshake,
    );
    let mut mode = Mode {
        limits,
        listener,
        shared,
        expires_at_unix_seconds,
        input,
        signals,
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
    signals: &'a AtomicUsize,
    emit: &'a mut dyn FnMut(&PairEvent<'_>) -> bool,
}

impl Mode<'_> {
    fn end(&self, reason: EndReason) {
        self.shared.session().end(reason);
    }

    fn signals(&self) -> usize {
        self.signals.load(Ordering::Acquire)
    }

    /// The monotonic clock may stand still while the computer sleeps, and the
    /// wall clock may be set back: whichever ends first counts.
    fn wall_clock_over(&self, more: Duration) -> bool {
        let end = self.expires_at_unix_seconds.saturating_add(more.as_secs());
        (self.limits.wall_clock)() >= end
    }

    /// Serves until the owner typed the right code (the request to sign) or the
    /// session ended.
    fn await_code(&mut self) -> Result<Vec<u8>, EndReason> {
        let mut announced = false;
        let mut unexpected = 0;
        loop {
            self.shared.accept(&self.listener);
            if self.signals() > 0 {
                self.end(EndReason::Cancelled);
            }
            if self.wall_clock_over(Duration::ZERO) {
                self.end(EndReason::Expired);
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
            match self.input.try_recv() {
                Ok(ConsoleInput::Line(_)) if !announced => {
                    unexpected += 1;
                    if unexpected >= MAX_UNEXPECTED_LINES {
                        self.end(EndReason::CodeNotEntered);
                    } else if !(self.emit)(&PairEvent::CodeNotExpected) {
                        self.end(EndReason::Cancelled);
                    }
                }
                Ok(ConsoleInput::Line(line)) => {
                    let typed = self.shared.session().type_code(&line, self.shared.now());
                    let shown = match typed {
                        // The last moment to cancel: issuing starts now.
                        Typed::Matched { csr } if self.signals() == 0 => return Ok(csr),
                        Typed::Matched { .. } => false,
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
                // Every line from before the question is gone: ask.
                Err(TryRecvError::Empty) if expected && !announced => {
                    announced = true;
                    if !(self.emit)(&PairEvent::CodeNeeded) {
                        self.end(EndReason::Cancelled);
                    }
                }
                Err(TryRecvError::Empty) => std::thread::sleep(TICK),
            }
        }
    }

    /// Lets replies that are under way be written, for a moment: the process
    /// ends after the mode.
    fn finish_replies(&self, patience: usize) {
        let until = self.shared.now() + LAST_REPLIES;
        while self.shared.answering() && self.shared.now() < until && self.signals() <= patience {
            std::thread::sleep(TICK);
        }
    }

    /// Lets the joiner learn why, for a moment, then reports the end.
    fn finish_unpaired(&mut self, reason: EndReason) -> Outcome {
        let until = self.shared.now() + self.limits.farewell;
        // The signal that ended the pairing is not a second one.
        let patience = self.signals().min(1);
        while self.shared.session().joined()
            && !self.shared.farewell_sent()
            && self.shared.now() < until
            && self.signals() <= patience
        {
            self.shared.accept(&self.listener);
            std::thread::sleep(TICK);
        }
        self.finish_replies(patience);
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
            if waited
                || now >= self.limits.serving
                || self.wall_clock_over(self.limits.collection)
                || self.signals() > 0
            {
                self.finish_replies(1);
                return if self.shared.confirmed() {
                    Delivery::Confirmed
                } else if self.shared.certificate_sent().is_some() {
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

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, ProviderSetupError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *bytes)
        .map_err(|_error| ProviderSetupError::Failed("random source unavailable".into()))?;
    Ok(bytes)
}
