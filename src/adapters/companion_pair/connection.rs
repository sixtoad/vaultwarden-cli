//! The mode's connections: server-authenticated TLS, one bounded POST each, as
//! the companion listener's (`companion::read_body`). At most eight at a time,
//! and three from one address, so that one stranger cannot hold every place.
use crate::access::pairing::session::PairingSession;
use crate::access::pairing::wire::{PairMessage, PairReply};
use crate::adapters::companion::{DeadlineStream, encode_reply, read_body};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 8;
const MAX_PER_ADDRESS: usize = 3;
/// For the handshake and the request together, and again for the reply. The
/// handshake alone has less (`Limits::handshake`).
const DEADLINE: Duration = Duration::from_secs(5);

struct Inner {
    started: Instant,
    tls: Arc<rustls::ServerConfig>,
    session: Mutex<PairingSession>,
    handshake: Duration,
    /// The peer of every open connection.
    open: Mutex<Vec<IpAddr>>,
    /// Requests that were read and whose reply is not written yet.
    answering: AtomicUsize,
    /// When the certificate was last written whole.
    certificate_sent: Mutex<Option<Duration>>,
    /// The joiner itself, not somebody else, was told why the pairing ended.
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
    pub(super) fn new(
        tls: Arc<rustls::ServerConfig>,
        session: PairingSession,
        handshake: Duration,
    ) -> Self {
        Self(Arc::new(Inner {
            started: Instant::now(),
            tls,
            session: Mutex::new(session),
            handshake,
            open: Mutex::new(Vec::new()),
            answering: AtomicUsize::new(0),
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
    pub(super) fn answering(&self) -> bool {
        self.0.answering.load(Ordering::Acquire) > 0
    }
    pub(super) fn confirmed(&self) -> bool {
        self.0.confirmed.load(Ordering::Acquire)
    }

    /// Takes what is waiting, without blocking. A connection beyond the limit
    /// is closed at once. The threads are not joined: each ends by its deadline
    /// and can no longer change a session that ended.
    pub(super) fn accept(&self, listener: &TcpListener) {
        for _ in 0..MAX_CONNECTIONS {
            let Ok((socket, peer)) = listener.accept() else {
                return;
            };
            let peer = peer.ip().to_canonical();
            if !admit(&mut lock(&self.0.open), peer) {
                continue;
            }
            let slot = Slot(self.0.clone(), peer);
            // Without a thread the closure is dropped: the connection closes
            // and its place is free again.
            let _ignored = std::thread::Builder::new().spawn(move || {
                // Whatever went wrong with one client is only its own problem.
                let _ignored = slot.0.serve(socket);
            });
        }
    }
}

/// Takes a place for `peer`, if there is one.
fn admit(open: &mut Vec<IpAddr>, peer: IpAddr) -> bool {
    let its_own = open.iter().filter(|other| **other == peer).count();
    let free = open.len() < MAX_CONNECTIONS && its_own < MAX_PER_ADDRESS;
    if free {
        open.push(peer);
    }
    free
}

struct Slot(Arc<Inner>, IpAddr);
impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = lock(&self.0.open);
        if let Some(at) = open.iter().position(|peer| *peer == self.1) {
            open.swap_remove(at);
        }
    }
}

/// Counts one reply from before the session can change until it is written.
struct Answering<'a>(&'a AtomicUsize);
impl<'a> Answering<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(count)
    }
}
impl Drop for Answering<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Inner {
    fn serve(&self, socket: TcpStream) -> Option<()> {
        // macOS hands the listener's non-blocking mode to an accepted socket.
        socket.set_nonblocking(false).ok()?;
        let started = Instant::now();
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(self.tls.clone()).ok()?,
            DeadlineStream {
                stream: socket,
                deadline: started + self.handshake,
            },
        );
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).ok()?;
        }
        stream.sock.deadline = started + DEADLINE;
        let body = read_body(&mut stream).ok();
        let _answering = Answering::new(&self.answering);
        let mut from_joiner = false;
        let reply = body.and_then(|body| {
            // One request per connection: more bytes make it no request.
            match stream.conn.reader().read(&mut [0]) {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => return None,
            }
            let message: PairMessage = serde_json::from_slice(&body).ok()?;
            // Only the joiner can send these two and learn the end from them.
            from_joiner = !matches!(message, PairMessage::Join { .. });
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
            Some(PairReply::Ended { .. }) if from_joiner => {
                self.farewell_sent.store(true, Ordering::Release);
            }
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

#[cfg(test)]
impl Shared {
    /// A reply that takes a moment to write; `sent`: it has the certificate.
    pub(super) fn slow_reply(&self, sent: Option<Duration>) -> std::thread::JoinHandle<()> {
        let inner = self.0.clone();
        let (started, running) = std::sync::mpsc::channel();
        let reply = std::thread::spawn(move || {
            let _answering = Answering::new(&inner.answering);
            started.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(200));
            *lock(&inner.certificate_sent) = sent;
        });
        running.recv().unwrap();
        reply
    }

    pub(super) fn stuck_reply(&self) -> impl Drop + use<> {
        struct Stuck(Arc<Inner>);
        impl Drop for Stuck {
            fn drop(&mut self) {
                self.0.answering.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.0.answering.fetch_add(1, Ordering::AcqRel);
        Stuck(self.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_never_holds_every_place() {
        let ip = |last: u8| IpAddr::from([10, 0, 0, last]);
        let mut open = Vec::new();
        let taken = |open: &mut Vec<_>, last| (0..9).filter(|_| admit(open, ip(last))).count();
        assert_eq!(taken(&mut open, 1), 3);
        assert_eq!(taken(&mut open, 2), 3);
        assert_eq!(taken(&mut open, 3), 2, "eight in all");
        assert!(!admit(&mut open, ip(4)));
    }
}
