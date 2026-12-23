//! `vwp1.<base64url>`: pin (32), id (16), secret (32), expiry (u64, big-endian
//! Unix seconds), endpoint (`host:port`, the rest). One spelling only.
use crate::provider::approval_v2::base64url_decode;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use zeroize::Zeroizing;

const PREFIX: &str = "vwp1.";
const FIXED: usize = 32 + 16 + 32 + 8;
/// A 253-character name, a colon and a five-digit port.
const MAX_ENDPOINT: usize = 259;
/// base64url of the longest payload, and the prefix.
pub const MAX_TEXT: usize = PREFIX.len() + (FIXED + MAX_ENDPOINT).div_ceil(3) * 4;

/// No `Debug`: it holds the secret.
#[derive(Clone)]
pub struct Invitation {
    pub(crate) pin: [u8; 32],
    pub(crate) id: [u8; 16],
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub expires_at_unix_seconds: u64,
    pub host: String,
    pub port: u16,
}

impl Invitation {
    /// White space around a pasted text is dropped; anything else must be exact.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.len() > MAX_TEXT {
            return None;
        }
        let payload = Zeroizing::new(base64url_decode(text.strip_prefix(PREFIX)?)?);
        if payload.len() <= FIXED {
            return None;
        }
        let (fixed, endpoint) = payload.split_at(FIXED);
        let (host, port) = parse_endpoint(std::str::from_utf8(endpoint).ok()?)?;
        Some(Self {
            pin: fixed[..32].try_into().ok()?,
            id: fixed[32..48].try_into().ok()?,
            secret: Zeroizing::new(fixed[48..80].try_into().ok()?),
            expires_at_unix_seconds: u64::from_be_bytes(fixed[80..].try_into().ok()?),
            host,
            port,
        })
    }

    /// `host:port`, with an IPv6 address in brackets.
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The provider entry's pin, as lowercase hex.
    pub fn pin_hex(&self) -> String {
        self.pin.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

/// The canonical spelling only: an IPv4 address, an IPv6 address in brackets or
/// a lowercase DNS name, and a port without leading zeros. An address must be
/// one that a provider listens on.
fn parse_endpoint(text: &str) -> Option<(String, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|value| *value > 0 && value.to_string() == port)?;
    let host = if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        let address: Ipv6Addr = inner.parse().ok()?;
        (address.to_string() == inner && private(address.into())).then_some(inner)?
    } else {
        let accepted = host
            .parse::<Ipv4Addr>()
            .map_or_else(|_| valid_name(host), |address| private(address.into()));
        accepted.then_some(host)?
    };
    Some((host.to_owned(), port))
}

/// The provider's rule (`provider_tls::private_companion_ip`): loopback, RFC
/// 1918, `100.64.0.0/10` or `fc00::/7`.
fn private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4 == Ipv4Addr::LOCALHOST || v4.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST || v6.segments()[0] & 0xfe00 == 0xfc00,
    }
}

/// The provider's rule (`setup_tools::well_formed_dns_name`).
fn valid_name(name: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    name.len() <= 253
        && name.split('.').all(label)
        && name
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}
