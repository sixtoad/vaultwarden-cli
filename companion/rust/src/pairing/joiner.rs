//! The joiner as a state machine without a connection: the next request, and
//! what its reply means. A lost reply changes nothing: the same request, or the
//! next `pair_status`, is simply sent again.
use super::invitation::Invitation;
use super::{transcript, PairingError, CLOCK_TOLERANCE, VERSION};
use crate::provider::approval_v2::{base64url, base64url_decode};
use crate::setup::csr::{valid_label, MAX_CSR_BYTES};
use serde::Deserialize;
use zeroize::Zeroizing;

/// The provider's whole serving time, and so the most it can promise.
pub(super) const MAX_EXPIRES_IN: u64 = 600;
/// More than any certificate that fits the provider's framing needs.
const MAX_CERTIFICATE: usize = 8192;

/// Why the provider ended the pairing with nothing enrolled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    CodeMismatch,
    CodeNotEntered,
    DuplicateJoin,
    TooManyFailures,
    Expired,
    Cancelled,
    Unavailable,
    /// This join was refused: an unknown invitation or a wrong secret.
    InvalidInvitation,
    /// This join was refused: the certificate request.
    InvalidRequest,
    /// This join was refused: another one holds the invitation.
    AlreadyUsed,
}

/// The returned certificates (DER), not yet checked against anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    pub certificate: Vec<u8>,
    pub client_ca: Vec<u8>,
    pub server_ca: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Progress {
    /// Show `code`; the owner types it at the provider.
    Waiting {
        /// The label the provider will enroll this companion under.
        label: String,
        code: String,
        expires_in_seconds: u64,
    },
    /// Verified certificates are here, from a provider that nobody has
    /// identified: a replaced invitation leads to another one, which needs no
    /// code to say this. Ask the owner whether the provider's own console says
    /// `enrolled`, and only then call `PairingClient::confirm`.
    EnrolledUnconfirmed,
    Ended(EndReason),
}

/// What a reply means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Progress(Progress),
    /// To be verified before it counts as `Progress::EnrolledUnconfirmed`.
    Issued(Issued),
}

/// Without the code, so that no log line can carry it.
impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Waiting { .. } => f.write_str("Waiting"),
            Self::EnrolledUnconfirmed => f.write_str("EnrolledUnconfirmed"),
            Self::Ended(reason) => write!(f, "Ended({reason:?})"),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
enum Reply {
    Joined {
        version: u8,
        label: String,
        provider_nonce: String,
        provider_mac: String,
        expires_in_seconds: u64,
    },
    Waiting {
        version: u8,
        expires_in_seconds: u64,
    },
    Enrolled {
        version: u8,
        certificate: String,
        client_ca: String,
        server_ca: String,
    },
    Ended {
        version: u8,
        reason: EndReason,
    },
    Rejected {
        version: u8,
        reason: EndReason,
    },
}

struct Joined {
    hash: [u8; 32],
    label: String,
    code: String,
}

/// No `Debug`: it holds the secret and the code.
pub struct Joiner {
    invitation: Invitation,
    csr: Vec<u8>,
    nonce: Zeroizing<[u8; 32]>,
    joined: Option<Joined>,
}

impl Joiner {
    /// `nonce` is fresh randomness, for this joiner only.
    pub fn new(
        invitation: Invitation,
        csr: Vec<u8>,
        nonce: [u8; 32],
        now_unix_seconds: u64,
    ) -> Result<Self, PairingError> {
        if csr.is_empty() || csr.len() > MAX_CSR_BYTES {
            return Err(PairingError::Request);
        }
        if now_unix_seconds >= invitation.expires_at_unix_seconds {
            return Err(PairingError::Expired);
        }
        // An honest invitation cannot be good for that long: this clock is slow,
        // and the new certificate would be refused after it was enrolled.
        if behind(&invitation, MAX_EXPIRES_IN, now_unix_seconds) {
            return Err(PairingError::Clock);
        }
        Ok(Self {
            invitation,
            csr,
            nonce: Zeroizing::new(nonce),
            joined: None,
        })
    }

    pub fn invitation(&self) -> &Invitation {
        &self.invitation
    }
    pub fn csr(&self) -> &[u8] {
        &self.csr
    }

    /// The next request body: the join until it was answered, then the status.
    pub fn request(&self) -> Vec<u8> {
        let Some(joined) = &self.joined else {
            return self.join_request();
        };
        self.later("status", joined)
    }

    /// Tells the provider that the certificate is stored, so that it can stop.
    pub fn received_request(&self) -> Result<Vec<u8>, PairingError> {
        let joined = self.joined.as_ref().ok_or(PairingError::State)?;
        Ok(self.later("received", joined))
    }

    fn join_bytes(&self) -> Vec<u8> {
        let commitment = transcript::commitment(&self.nonce);
        transcript::join(&self.invitation, &self.csr, &commitment)
    }

    fn join_request(&self) -> Vec<u8> {
        body(serde_json::json!({
            "command": "pair_join",
            "version": VERSION,
            "invitation_id": base64url(&self.invitation.id),
            "csr": base64url(&self.csr),
            "commitment": base64url(&transcript::commitment(&self.nonce)),
            "mac": base64url(&transcript::join_mac(&self.invitation, &self.join_bytes())),
        }))
    }

    fn later(&self, action: &str, joined: &Joined) -> Vec<u8> {
        body(serde_json::json!({
            "command": format!("pair_{action}"),
            "version": VERSION,
            "invitation_id": base64url(&self.invitation.id),
            "joiner_nonce": base64url(self.nonce.as_ref()),
            "token": base64url(&transcript::token(&self.invitation, action, &joined.hash)),
        }))
    }

    /// The reply to `request`. An error ends the pairing on this side.
    pub fn reply(&mut self, body: &[u8], now_unix_seconds: u64) -> Result<Answer, PairingError> {
        let reply: Reply = serde_json::from_slice(body).map_err(|_| PairingError::Response)?;
        let (Reply::Joined { version, .. }
        | Reply::Waiting { version, .. }
        | Reply::Enrolled { version, .. }
        | Reply::Ended { version, .. }
        | Reply::Rejected { version, .. }) = &reply;
        if *version != VERSION {
            return Err(PairingError::Response);
        }
        match (reply, &self.joined) {
            (
                Reply::Joined {
                    label,
                    provider_nonce,
                    provider_mac,
                    expires_in_seconds,
                    ..
                },
                None,
            ) => {
                self.joined = Some(self.verify_joined(label, &provider_nonce, &provider_mac)?);
                self.waiting(expires_in_seconds, now_unix_seconds)
            }
            (
                Reply::Waiting {
                    expires_in_seconds, ..
                },
                Some(_),
            ) => self.waiting(expires_in_seconds, now_unix_seconds),
            (
                Reply::Enrolled {
                    certificate,
                    client_ca,
                    server_ca,
                    ..
                },
                Some(_),
            ) => Ok(Answer::Issued(Issued {
                certificate: der(&certificate)?,
                client_ca: der(&client_ca)?,
                server_ca: der(&server_ca)?,
            })),
            (Reply::Ended { reason, .. } | Reply::Rejected { reason, .. }, _) => {
                Ok(Answer::Progress(Progress::Ended(reason)))
            }
            _ => Err(PairingError::Response),
        }
    }

    /// The provider's half: only the holder of the secret can answer this join.
    fn verify_joined(&self, label: String, nonce: &str, mac: &str) -> Result<Joined, PairingError> {
        let fixed = |text: &str| -> Result<[u8; 32], PairingError> {
            base64url_decode(text)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(PairingError::Response)
        };
        if !valid_label(&label) {
            return Err(PairingError::Response);
        }
        let full = transcript::full(&self.join_bytes(), &label, &fixed(nonce)?);
        if !transcript::verify_provider(&self.invitation, &full, &fixed(mac)?) {
            return Err(PairingError::ProviderProof);
        }
        let hash = transcript::code_hash(&full, &self.nonce);
        Ok(Joined {
            code: transcript::code(&self.invitation, &hash),
            hash,
            label,
        })
    }

    fn waiting(
        &self,
        expires_in_seconds: u64,
        now_unix_seconds: u64,
    ) -> Result<Answer, PairingError> {
        let joined = self.joined.as_ref().ok_or(PairingError::State)?;
        if expires_in_seconds > MAX_EXPIRES_IN {
            return Err(PairingError::Response);
        }
        // Now the provider's own count of the time left is known: no code is
        // shown when the certificate could not be accepted.
        if behind(&self.invitation, expires_in_seconds, now_unix_seconds) {
            return Err(PairingError::Clock);
        }
        Ok(Answer::Progress(Progress::Waiting {
            label: joined.label.clone(),
            code: joined.code.clone(),
            expires_in_seconds,
        }))
    }
}

/// Whether `now` is too far behind the provider's clock, when the invitation
/// has at most `left` seconds.
fn behind(invitation: &Invitation, left: u64, now: u64) -> bool {
    invitation.expires_at_unix_seconds.saturating_sub(now) > left + CLOCK_TOLERANCE
}

fn body(value: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&value).expect("a pairing message is always serializable")
}

fn der(text: &str) -> Result<Vec<u8>, PairingError> {
    base64url_decode(text)
        .filter(|der| (1..=MAX_CERTIFICATE).contains(&der.len()))
        .ok_or(PairingError::Response)
}

#[cfg(test)]
#[path = "joiner_tests.rs"]
mod tests;
