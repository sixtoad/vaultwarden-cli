//! The joining half of offline pairing with a provider on another machine
//! (docs/companion-protocol.md, "Pairing mode"; the provider's half is
//! `vaultwarden-accessd --companion-pair`). The companion has no certificate
//! yet: it trusts only the server leaf pinned in the invitation, sends its
//! certificate request and shows an 8-digit code the owner types there. The
//! code protects the provider; what protects this side is `PairingClient::confirm`.
//!
//! `invitation`, `joiner` and `transcript` are pure and build everywhere.
//! `client`, `tls` and `certificates` need rustls, which the phones do not
//! build yet (phase M3 of docs/design/mobile-guided-pairing.md): moving that
//! dependency and `desktop::transport` is all that takes.
pub mod invitation;
pub mod joiner;
mod transcript;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub mod certificates;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub mod client;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod tls;

pub const VERSION: u8 = 1;
/// How far this computer's clock may be behind the provider's, in seconds. The
/// new certificate is valid from the provider's "now".
pub const CLOCK_TOLERANCE: u64 = 600;

/// Closed codes: never a secret, an address, OS text or certificate detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingError {
    /// Not a `vwp1.` invitation.
    Invitation,
    /// The invitation's time is over.
    Expired,
    /// This computer's clock is more than `CLOCK_TOLERANCE` behind.
    Clock,
    /// The caller's certificate request is not usable.
    Request,
    /// No answer this time; ask again.
    Unreachable,
    /// Something else answered at the provider's address this time; ask again.
    WrongServer,
    /// An answer outside the protocol.
    Response,
    /// The provider did not prove the invitation's secret.
    ProviderProof,
    /// The returned certificates do not belong to this request and server.
    Certificate,
    /// Nothing to do in this state.
    State,
}

impl PairingError {
    /// Whether the same pairing can go on with another `poll`.
    pub fn retryable(self) -> bool {
        matches!(self, Self::Unreachable | Self::WrongServer)
    }
}
