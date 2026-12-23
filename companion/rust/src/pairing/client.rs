//! The joiner with its connection: one pinned POST for every `poll`, so a
//! network change or a suspended app loses nothing but time.
use super::invitation::Invitation;
use super::joiner::{Issued, Joiner, Progress};
use super::{certificates, tls, PairingError};
use crate::desktop::rules::Endpoint;
use crate::desktop::transport::{post, TransportError};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TIMEOUT: Duration = Duration::from_secs(5);
/// After the provider's last promise: it may still hand over a certificate.
const COLLECTION: Duration = Duration::from_secs(40);

pub struct PairingClient {
    joiner: Joiner,
    endpoint: Endpoint,
    /// When an unreachable provider is certainly gone.
    gone_at: Instant,
    outcome: Option<Result<Progress, PairingError>>,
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
        Ok(Self {
            joiner: Joiner::new(invitation, csr, nonce, now.as_secs())?,
            endpoint,
            // A provider never serves longer than ten minutes.
            gone_at: Instant::now() + Duration::from_secs(left.min(600)) + COLLECTION,
            outcome: None,
        })
    }

    /// One exchange. Call it about once a second until it returns a final
    /// result: `Enrolled` (verified), `Ended`, or an error that is not
    /// `retryable`. A final result is returned again without a connection.
    pub fn poll(&mut self) -> Result<Progress, PairingError> {
        if let Some(outcome) = &self.outcome {
            return outcome.clone();
        }
        let result = self.exchange();
        let result = match result {
            Err(PairingError::Unreachable) if Instant::now() >= self.gone_at => {
                Err(PairingError::Expired)
            }
            other => other,
        };
        if !matches!(
            result,
            Ok(Progress::Waiting { .. }) | Err(PairingError::Unreachable)
        ) {
            self.outcome = Some(result.clone());
        }
        result
    }

    fn exchange(&mut self) -> Result<Progress, PairingError> {
        let (reply, leaf) = self.send(&self.joiner.request())?;
        let progress = self.joiner.reply(&reply)?;
        if let Progress::Enrolled(issued) = &progress {
            self.verify(issued, &leaf)?;
        }
        Ok(progress)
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

    /// Call this once the certificate is stored for good; the provider then
    /// stops at once. The enrollment does not depend on it.
    pub fn received(&mut self) -> Result<(), PairingError> {
        if !matches!(self.outcome, Some(Ok(Progress::Enrolled(_)))) {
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
