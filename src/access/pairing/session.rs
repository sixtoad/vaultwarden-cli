//! The provider's half as a state machine: one invitation, one join, one code
//! attempt. The caller supplies time (since the start), randomness, the check
//! of a certificate request, and does the issuing.
//!
//! ```text
//! Open ── join ── opened (first status) ── right code ─▶ Committing ─▶ Enrolled
//!   └─ wrong code, second join, 3 bad proofs, expiry, cancel ─▶ Ended (final)
//! ```
use super::invitation::Invitation;
use super::transcript;
use super::wire::{PairMessage, PairReply, Rejection};
use super::{EndReason, MAX_MALFORMED_CODES, MAX_PROOF_FAILURES, PAIRING_VERSION};
use crate::access::enrollment::transcript::{codes_equal, normalize_code};
use crate::access::enrollment::{b64, decode_fixed};
use std::time::Duration;

/// What the joiner receives once it is enrolled (DER, all public).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    pub certificate: Vec<u8>,
    pub client_ca: Vec<u8>,
    pub server_ca: Vec<u8>,
}

struct Join {
    csr: Vec<u8>,
    commitment: [u8; 32],
    provider_nonce: [u8; 32],
    full: Vec<u8>,
}

enum State {
    Open,
    /// The right code was typed; the caller is issuing and enrolling.
    Committing,
    Enrolled(Issued),
    Ended(EndReason),
}

/// What one typed line did.
#[derive(Debug, PartialEq, Eq)]
pub enum Typed {
    /// No joiner is waiting for a code: the line was dropped, not compared.
    NotExpected,
    /// Not eight digits; not an attempt.
    Malformed { left: u8 },
    /// The session ended with nothing enrolled.
    Ended,
    /// The right code: issue for this request, then call `enrolled` or `end`.
    Matched { csr: Vec<u8> },
}

pub struct PairingSession {
    invitation: Invitation,
    label: String,
    deadline: Duration,
    acceptable_csr: fn(&[u8]) -> bool,
    state: State,
    join: Option<Join>,
    /// The transcript hash, once the joiner opened its commitment.
    opened: Option<[u8; 32]>,
    received: bool,
    bad_proofs: u8,
    malformed_codes: u8,
}

impl PairingSession {
    pub fn new(
        invitation: Invitation,
        label: String,
        deadline: Duration,
        acceptable_csr: fn(&[u8]) -> bool,
    ) -> Self {
        Self {
            invitation,
            label,
            deadline,
            acceptable_csr,
            state: State::Open,
            join: None,
            opened: None,
            received: false,
            bad_proofs: 0,
            malformed_codes: 0,
        }
    }

    pub fn code_expected(&self) -> bool {
        matches!(self.state, State::Open) && self.opened.is_some()
    }
    pub fn joined(&self) -> bool {
        self.join.is_some()
    }
    pub fn received(&self) -> bool {
        self.received
    }
    pub fn end_reason(&self) -> Option<EndReason> {
        match self.state {
            State::Ended(reason) => Some(reason),
            _ => None,
        }
    }

    /// Ends an open or committing session; an enrollment is never undone here.
    pub fn end(&mut self, reason: EndReason) {
        if matches!(self.state, State::Open | State::Committing) {
            self.state = State::Ended(reason);
        }
    }

    pub fn expire(&mut self, now: Duration) {
        if matches!(self.state, State::Open) && now >= self.deadline {
            self.state = State::Ended(EndReason::Expired);
        }
    }

    pub fn enrolled(&mut self, issued: Issued) {
        if matches!(self.state, State::Committing) {
            self.state = State::Enrolled(issued);
        }
    }

    /// One line from the owner's console.
    pub fn type_code(&mut self, line: &str, now: Duration) -> Typed {
        self.expire(now);
        let (State::Open, Some(hash), Some(join)) = (&self.state, &self.opened, &self.join) else {
            return Typed::NotExpected;
        };
        let Some(typed) = normalize_code(line) else {
            self.malformed_codes += 1;
            if self.malformed_codes >= MAX_MALFORMED_CODES {
                self.end(EndReason::CodeNotEntered);
                return Typed::Ended;
            }
            return Typed::Malformed {
                left: MAX_MALFORMED_CODES - self.malformed_codes,
            };
        };
        if !codes_equal(&typed, &transcript::code(&self.invitation, hash)) {
            self.end(EndReason::CodeMismatch);
            return Typed::Ended;
        }
        let csr = join.csr.clone();
        self.state = State::Committing;
        Typed::Matched { csr }
    }

    /// One message. `None`: not a message of this version, answered as a
    /// malformed request. `provider_nonce` is fresh randomness for a first join.
    pub fn handle(
        &mut self,
        message: &PairMessage,
        now: Duration,
        provider_nonce: [u8; 32],
    ) -> Option<PairReply> {
        if message.version() != PAIRING_VERSION {
            return None;
        }
        self.expire(now);
        Some(match message {
            PairMessage::Join {
                invitation_id,
                csr,
                commitment,
                mac,
                ..
            } => {
                let csr = decode_bytes(csr)?;
                let (commitment, mac) = (decode_fixed(commitment)?, decode_fixed::<32>(mac)?);
                if decode_fixed(invitation_id)? != self.invitation.id {
                    return Some(rejected(Rejection::InvalidInvitation));
                }
                self.handle_join(csr, commitment, &mac, now, provider_nonce)
            }
            PairMessage::Status {
                invitation_id,
                joiner_nonce,
                token,
                ..
            } => {
                let hash = match self.session(
                    transcript::STATUS,
                    decode_fixed(invitation_id)?,
                    decode_fixed(joiner_nonce)?,
                    decode_fixed(token)?,
                ) {
                    Ok(hash) => hash,
                    Err(reply) => return Some(reply),
                };
                self.opened = Some(hash);
                self.progress(now)
            }
            PairMessage::Received {
                invitation_id,
                joiner_nonce,
                token,
                ..
            } => {
                if let Err(reply) = self.session(
                    transcript::RECEIVED,
                    decode_fixed(invitation_id)?,
                    decode_fixed(joiner_nonce)?,
                    decode_fixed(token)?,
                ) {
                    return Some(reply);
                }
                if matches!(self.state, State::Enrolled(_)) {
                    self.received = true;
                }
                self.progress(now)
            }
        })
    }

    fn handle_join(
        &mut self,
        csr: Vec<u8>,
        commitment: [u8; 32],
        mac: &[u8; 32],
        now: Duration,
        provider_nonce: [u8; 32],
    ) -> PairReply {
        let proof = transcript::join(&self.invitation, &csr, &commitment);
        if !transcript::verify_join(&self.invitation, &proof, mac) {
            return self.bad_proof();
        }
        match self.state {
            State::Open => {}
            State::Ended(reason) => return ended(reason),
            State::Committing | State::Enrolled(_) => return rejected(Rejection::AlreadyUsed),
        }
        if let Some(join) = &self.join {
            // The same join again: its reply was lost, so repeat it.
            if join.csr == csr && join.commitment == commitment {
                return self.joined_reply(join, now);
            }
            self.end(EndReason::DuplicateJoin);
            return rejected(Rejection::AlreadyUsed);
        }
        if !(self.acceptable_csr)(&csr) {
            // It counts, so that this parser cannot be tried without bound.
            self.count_failure();
            return rejected(Rejection::InvalidRequest);
        }
        let join = Join {
            full: transcript::full(&proof, &self.label, &provider_nonce),
            csr,
            commitment,
            provider_nonce,
        };
        let reply = self.joined_reply(&join, now);
        self.join = Some(join);
        reply
    }

    fn joined_reply(&self, join: &Join, now: Duration) -> PairReply {
        PairReply::Joined {
            version: PAIRING_VERSION,
            label: self.label.clone(),
            provider_nonce: b64(&join.provider_nonce),
            provider_mac: b64(&transcript::provider_mac(&self.invitation, &join.full)),
            expires_in_seconds: self.remaining(now),
        }
    }

    /// Checks that a later message is the joiner's: it opens the commitment
    /// and carries the token of `action`. Returns the transcript hash.
    fn session(
        &mut self,
        action: &str,
        id: [u8; 16],
        joiner_nonce: [u8; 32],
        token: [u8; 32],
    ) -> Result<[u8; 32], PairReply> {
        if id != self.invitation.id {
            return Err(rejected(Rejection::InvalidInvitation));
        }
        let hash = self
            .join
            .as_ref()
            .filter(|join| transcript::commitment(&joiner_nonce) == join.commitment)
            .map(|join| transcript::code_hash(&join.full, &joiner_nonce))
            .filter(|hash| transcript::verify_token(&self.invitation, action, hash, &token));
        hash.ok_or_else(|| self.bad_proof())
    }

    fn progress(&self, now: Duration) -> PairReply {
        match &self.state {
            State::Open | State::Committing => PairReply::Waiting {
                version: PAIRING_VERSION,
                expires_in_seconds: self.remaining(now),
            },
            State::Enrolled(issued) => PairReply::Enrolled {
                version: PAIRING_VERSION,
                certificate: b64(&issued.certificate),
                client_ca: b64(&issued.client_ca),
                server_ca: b64(&issued.server_ca),
            },
            State::Ended(reason) => ended(*reason),
        }
    }

    fn remaining(&self, now: Duration) -> u64 {
        self.deadline.saturating_sub(now).as_secs()
    }

    fn bad_proof(&mut self) -> PairReply {
        self.count_failure();
        rejected(Rejection::InvalidInvitation)
    }

    fn count_failure(&mut self) {
        self.bad_proofs = self.bad_proofs.saturating_add(1);
        if self.bad_proofs >= MAX_PROOF_FAILURES && matches!(self.state, State::Open) {
            self.end(EndReason::TooManyFailures);
        }
    }
}

fn rejected(reason: Rejection) -> PairReply {
    PairReply::Rejected {
        version: PAIRING_VERSION,
        reason,
    }
}

fn ended(reason: EndReason) -> PairReply {
    PairReply::Ended {
        version: PAIRING_VERSION,
        reason,
    }
}

/// Canonical unpadded base64url.
fn decode_bytes(value: &str) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == value).then_some(bytes)
}
