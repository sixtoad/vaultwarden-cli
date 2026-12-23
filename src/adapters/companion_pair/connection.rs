//! The mode's connections: server-authenticated TLS, one bounded POST each, as
//! the companion listener's (`companion::read_body`), at most eight at a time.
use crate::access::pairing::session::PairingSession;
use crate::access::pairing::wire::{PairMessage, PairReply};
use crate::adapters::companion::{DeadlineStream, encode_reply, read_body};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 8;
/// For the handshake and the request together, and again for the reply.
const DEADLINE: Duration = Duration::from_secs(5);

struct Inner {
    started: Instant,
    tls: Arc<rustls::ServerConfig>,
    session: Mutex<PairingSession>,
    open: AtomicUsize,
    /// When the certificate was last written whole.
    certificate_sent: Mutex<Option<Duration>>,
    farewell_sent: AtomicBool,
    /// The joiner said it has the certificate, and was answered.
    confirmed: AtomicBool,
}

pub(super) struct Shared(Arc<Inner>);

/// A thread that panicked holds no half-made change: every transition is one
/// assignment. The mode still has to end in order.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    pub(super) fn new(tls: Arc<rustls::ServerConfig>, session: PairingSession) -> Self {
        Self(Arc::new(Inner {
            started: Instant::now(),
            tls,
            session: Mutex::new(session),
            open: AtomicUsize::new(0),
            certificate_sent: Mutex::new(None),
            farewell_sent: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
        }))
    }
    pub(super) fn now(&self) -> Duration {
        self.0.started.elapsed()
    }
    pub(super) fn session(&self) -> MutexGuard<'_, PairingSession> {
        lock(&self.0.session)
    }
    pub(super) fn certificate_sent(&self) -> Option<Duration> {
        *lock(&self.0.certificate_sent)
    }
    pub(super) fn farewell_sent(&self) -> bool {
        self.0.farewell_sent.load(Ordering::Acquire)
    }

    pub(super) fn confirmed(&self) -> bool {
        self.0.confirmed.load(Ordering::Acquire)
    }

    /// Takes what is waiting, without blocking. A connection beyond the limit
    /// is closed at once. The threads are not joined: each ends by its deadline
    /// and can no longer change a session that ended.
    pub(super) fn accept(&self, listener: &TcpListener) {
        for _ in 0..MAX_CONNECTIONS {
            let Ok((socket, _)) = listener.accept() else {
                return;
            };
            if self.0.open.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                self.0.open.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            let slot = Slot(self.0.clone());
            std::thread::spawn(move || {
                // Whatever went wrong with one client is only its own problem.
                let _ignored = slot.0.serve(socket);
            });
        }
    }
}

struct Slot(Arc<Inner>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Inner {
    fn serve(&self, socket: TcpStream) -> Option<()> {
        // macOS hands the listener's non-blocking mode to an accepted socket.
        socket.set_nonblocking(false).ok()?;
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(self.tls.clone()).ok()?,
            DeadlineStream {
                stream: socket,
                deadline: Instant::now() + DEADLINE,
            },
        );
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).ok()?;
        }
        let reply = read_body(&mut stream).ok().and_then(|body| {
            // One request per connection: more bytes make it no request.
            match stream.conn.reader().read(&mut [0]) {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => return None,
            }
            let message: PairMessage = serde_json::from_slice(&body).ok()?;
            self.answer(&message)
        });
        let text = reply.as_ref().map_or_else(
            || encode_reply(400, r#"{"version":1,"error":"invalid_request"}"#),
            |reply| {
                let body = serde_json::to_string(reply).expect("a reply is always serializable");
                encode_reply(200, &body)
            },
        );
        stream.sock.deadline = Instant::now() + DEADLINE;
        let written = stream
            .write_all(text.as_bytes())
            .and_then(|()| stream.flush());
        // Only now may the mode end: the process exits with it. A joiner that
        // confirmed and left without its answer has the certificate all the same.
        if lock(&self.session).received() {
            self.confirmed.store(true, Ordering::Release);
        }
        written.ok()?;
        match reply {
            Some(PairReply::Enrolled { .. }) => {
                *lock(&self.certificate_sent) = Some(self.started.elapsed());
            }
            Some(PairReply::Ended { .. }) => self.farewell_sent.store(true, Ordering::Release),
            _ => {}
        }
        Some(())
    }

    fn answer(&self, message: &PairMessage) -> Option<PairReply> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).ok()?;
        lock(&self.session).handle(message, self.started.elapsed(), nonce)
    }
}
