//! Offline pairing of a companion on another machine
//! (docs/design/linux-setup-helper.md §9.3, "L4 as built" in §15.4).
//!
//! `vaultwarden-accessd --companion-pair` prints one invitation. The joining
//! companion has no client certificate yet: it connects to the pinned server
//! leaf, proves the invitation's secret and sends its certificate request.
//! Both ends derive an 8-digit code from the whole exchange; the joiner shows
//! it and the owner types it at the provider. Only then is a leaf issued and
//! enrolled, never as an administrator.
//!
//! This module is the pure protocol: no socket, clock, file or console. The
//! construction is #59's (`access::enrollment::transcript`) under its own domain.

use std::time::Duration;

pub mod invitation;
pub mod session;
#[cfg(test)]
pub(crate) mod test_joiner;
#[cfg(test)]
mod tests;
pub(crate) mod transcript;
pub mod wire;

pub const PAIRING_VERSION: u8 = 1;
/// The mode never serves longer than this (§9.3: at most 10 minutes).
pub const MAX_SERVING: Duration = Duration::from_secs(600);
/// Joining and typing the code end this long before `MAX_SERVING`, so that an
/// enrollment made at the last moment can still be collected within it.
pub const COLLECTION_WINDOW: Duration = Duration::from_secs(30);
/// Failed proofs that name this invitation, before it is burned.
pub const MAX_PROOF_FAILURES: u8 = 3;
/// Typed lines that are not eight digits, before the mode gives up. A
/// malformed line is not a code attempt; a well-formed wrong code is, and ends it.
pub const MAX_MALFORMED_CODES: u8 = 5;
/// Typed lines before the code was asked for, before the mode gives up: that is
/// a program that does not wait, not a person.
pub const MAX_UNEXPECTED_LINES: u8 = 20;

/// Why the mode ended with nothing enrolled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// The owner typed another code: a wrong invitation, provider or key.
    CodeMismatch,
    /// Too many typed lines were not a code.
    CodeNotEntered,
    /// A second, different join proved the secret: it is no longer private.
    DuplicateJoin,
    TooManyFailures,
    Expired,
    /// The console closed or a signal arrived.
    Cancelled,
    /// Issuing or enrolling failed.
    Unavailable,
}

impl EndReason {
    pub const fn name(self) -> &'static str {
        match self {
            Self::CodeMismatch => "code_mismatch",
            Self::CodeNotEntered => "code_not_entered",
            Self::DuplicateJoin => "duplicate_join",
            Self::TooManyFailures => "too_many_failures",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Unavailable => "unavailable",
        }
    }
}
