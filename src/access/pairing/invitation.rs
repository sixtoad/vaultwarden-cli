//! `vwp1.<base64url>`: what the owner carries to the joining companion.
//!
//! The payload is the server leaf pin (32), the invitation id (16), the secret
//! (32), the expiry (u64, big-endian Unix seconds) and the endpoint, which is
//! the rest: `host:port`, a private address or a DNS name. There is one
//! spelling for each value and nothing after it.
use crate::access::enrollment::b64;
use zeroize::Zeroizing;

pub const PREFIX: &str = "vwp1.";
/// A 253-character name, a colon and a five-digit port.
pub const MAX_ENDPOINT: usize = 259;

/// No `Debug`: it holds the secret.
pub struct Invitation {
    pub(crate) pin: [u8; 32],
    pub(crate) id: [u8; 16],
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub(crate) expires_at_unix_seconds: u64,
    pub(crate) endpoint: String,
}

impl Invitation {
    pub fn new(
        pin: [u8; 32],
        id: [u8; 16],
        secret: Zeroizing<[u8; 32]>,
        expires_at_unix_seconds: u64,
        endpoint: String,
    ) -> Self {
        Self {
            pin,
            id,
            secret,
            expires_at_unix_seconds,
            endpoint,
        }
    }

    /// The invitation text; it carries the secret.
    pub fn encode(&self) -> Zeroizing<String> {
        let mut payload = Zeroizing::new(Vec::with_capacity(88 + self.endpoint.len()));
        payload.extend(self.pin);
        payload.extend(self.id);
        payload.extend(self.secret.iter());
        payload.extend(self.expires_at_unix_seconds.to_be_bytes());
        payload.extend(self.endpoint.as_bytes());
        let encoded = Zeroizing::new(b64(&payload));
        Zeroizing::new([PREFIX, encoded.as_str()].concat())
    }
}

/// `host:port`, with an IPv6 address in brackets.
pub fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
