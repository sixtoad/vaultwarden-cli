//! The joiner with its connection: one pinned POST for every `poll`, so a
//! network change or a suspended app loses nothing but time.
use super::invitation::Invitation;
use super::joiner::{Answer, Issued, Joiner, Progress, MAX_EXPIRES_IN};
use super::{certificates, tls, PairingError};
use crate::desktop::rules::Endpoint;
use crate::desktop::transport::{post, TransportError};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TIMEOUT: Duration = Duration::from_secs(5);
/// After the provider's last promise: it may still hand over a certificate.
const COLLECTION: Duration = Duration::from_secs(40);

/// All that a provider entry needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paired {
    pub host: String,
    pub port: u16,
    /// SHA-256 of the server leaf, lowercase hex.
    pub server_pin: String,
    pub certificates: Issued,
}

pub struct PairingClient {
    joiner: Joiner,
    endpoint: Endpoint,
    /// When an unreachable provider is certainly gone: a guess by this
    /// computer's clock, until the provider says how much time is left.
    gone_at: Instant,
    /// `gone_at` is never later, whatever the provider says.
    gone_at_most: Instant,
    outcome: Option<Result<Progress, PairingError>>,
    /// Verified, and kept back until `confirm`.
    issued: Option<Issued>,
    confirmed: bool,
}

impl PairingClient {
    /// Checks the invitation and the request; opens no connection.
    pub fn new(invitation: &str, csr: Vec<u8>) -> Result<Self, PairingError> {
        let invitation = Invitation::parse(invitation).ok_or(PairingError::Invitation)?;
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| PairingError::State)?;
        let now = since_epoch();
        let endpoint = Endpoint {
            host: invitation.host.clone(),
            port: invitation.port,
        };
        let left = invitation
            .expires_at_unix_seconds
            .saturating_sub(now.as_secs());
        let begun = Instant::now();
        Ok(Self {
            joiner: Joiner::new(invitation, csr, nonce, now.as_secs())?,
            endpoint,
            gone_at: begun + Duration::from_secs(left.min(MAX_EXPIRES_IN)) + COLLECTION,
            gone_at_most: begun + Duration::from_secs(MAX_EXPIRES_IN) + COLLECTION,
            outcome: None,
            issued: None,
            confirmed: false,
        })
    }

    /// One exchange. Call it about once a second until it returns a final
    /// result: `EnrolledUnconfirmed`, `Ended`, or an error that is not
    /// `retryable`. A final result is returned again without a connection.
    pub fn poll(&mut self) -> Result<Progress, PairingError> {
        if let Some(outcome) = &self.outcome {
            return outcome.clone();
        }
        let result = self.exchange();
        let result = match result {
            Err(error) if error.retryable() && Instant::now() >= self.gone_at => {
                Err(PairingError::Expired)
            }
            other => other,
        };
        if let Ok(Progress::Waiting {
            expires_in_seconds, ..
        }) = &result
        {
            let left = Duration::from_secs(*expires_in_seconds);
            self.gone_at = (Instant::now() + left + COLLECTION).min(self.gone_at_most);
        }
        let again = match &result {
            Ok(progress) => matches!(progress, Progress::Waiting { .. }),
            Err(error) => error.retryable(),
        };
        if !again {
            self.outcome = Some(result.clone());
        }
        result
    }

    /// The invitation's public name.
    pub fn invitation_id(&self) -> [u8; 16] {
        self.joiner.invitation().id
    }

    fn exchange(&mut self) -> Result<Progress, PairingError> {
        let (reply, leaf) = self.send(&self.joiner.request())?;
        match self.joiner.reply(&reply, since_epoch().as_secs())? {
            Answer::Progress(progress) => Ok(progress),
            Answer::Issued(issued) => {
                self.verify(&issued, &leaf)?;
                self.issued = Some(issued);
                Ok(Progress::EnrolledUnconfirmed)
            }
        }
    }

    fn verify(&self, issued: &Issued, leaf: &[u8]) -> Result<(), PairingError> {
        certificates::verify(
            issued,
            self.joiner.csr(),
            leaf,
            &self.endpoint.host,
            since_epoch(),
        )
        .then_some(())
        .ok_or(PairingError::Certificate)
    }

    /// The owner says that the provider's own console reports this companion as
    /// enrolled. Nothing else vouches for the provider: before this call there
    /// is nothing to store.
    pub fn confirm(&mut self) -> Result<Paired, PairingError> {
        let certificates = self.issued.clone().ok_or(PairingError::State)?;
        self.confirmed = true;
        Ok(Paired {
            host: self.endpoint.host.clone(),
            port: self.endpoint.port,
            server_pin: self.joiner.invitation().pin_hex(),
            certificates,
        })
    }

    /// Call this once the certificate is stored for good; the provider then
    /// stops at once. The enrollment does not depend on it.
    pub fn received(&mut self) -> Result<(), PairingError> {
        if !self.confirmed {
            return Err(PairingError::State);
        }
        self.send(&self.joiner.received_request()?).map(drop)
    }

    fn send(&self, body: &[u8]) -> Result<(Vec<u8>, Vec<u8>), PairingError> {
        let (config, refused) =
            tls::config(self.joiner.invitation().pin).ok_or(PairingError::State)?;
        post(config, &self.endpoint, body, TIMEOUT).map_err(|error| {
            if refused.load(Ordering::Acquire) {
                return PairingError::WrongServer;
            }
            match error {
                TransportError::Timeout | TransportError::Transport => PairingError::Unreachable,
                TransportError::Oversized | TransportError::InvalidResponse => {
                    PairingError::Response
                }
            }
        })
    }
}

fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
