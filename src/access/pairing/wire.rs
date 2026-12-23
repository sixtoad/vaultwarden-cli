//! The three messages and their replies, in the companion protocol's framing
//! (docs/companion-protocol.md, "Pairing mode"). Unknown fields are refused.
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// No `Debug`: the tokens are bearer proofs.
#[derive(Deserialize)]
#[serde(tag = "command", deny_unknown_fields)]
pub enum PairMessage {
    #[serde(rename = "pair_join")]
    Join {
        version: u8,
        invitation_id: String,
        /// DER, base64url.
        csr: String,
        commitment: String,
        mac: String,
    },
    #[serde(rename = "pair_status")]
    Status {
        version: u8,
        invitation_id: String,
        joiner_nonce: String,
        token: String,
    },
    #[serde(rename = "pair_received")]
    Received {
        version: u8,
        invitation_id: String,
        joiner_nonce: String,
        token: String,
    },
}

impl Drop for PairMessage {
    fn drop(&mut self) {
        // A join carries no value that is still secret.
        if let Self::Status {
            joiner_nonce,
            token,
            ..
        }
        | Self::Received {
            joiner_nonce,
            token,
            ..
        } = self
        {
            joiner_nonce.zeroize();
            token.zeroize();
        }
    }
}

impl PairMessage {
    pub(crate) fn version(&self) -> u8 {
        match self {
            Self::Join { version, .. }
            | Self::Status { version, .. }
            | Self::Received { version, .. } => *version,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    /// Unknown invitation or a wrong proof; the two are not told apart.
    InvalidInvitation,
    /// The proof was right but the certificate request is not accepted.
    InvalidRequest,
    /// Another join holds this invitation.
    AlreadyUsed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum PairReply {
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
        /// The issued client leaf, DER.
        certificate: String,
        /// The CA that signed the client leaf, DER.
        client_ca: String,
        /// The CA that signed the pinned server leaf, DER.
        server_ca: String,
    },
    Ended {
        version: u8,
        reason: super::EndReason,
    },
    Rejected {
        version: u8,
        reason: Rejection,
    },
}
