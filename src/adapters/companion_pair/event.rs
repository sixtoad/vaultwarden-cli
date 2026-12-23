//! What the mode reports: one JSON object per line, for a person or a wizard.
use crate::access::pairing::EndReason;
use serde::Serialize;
use zeroize::Zeroizing;

/// Whether the joiner has the certificate of a completed enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    /// The joiner said so.
    Confirmed,
    /// Sent at least once, not confirmed.
    Sent,
    /// Never collected: revoke the enrolled fingerprint and pair again.
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    Paired { delivery: Delivery },
    NotPaired { reason: EndReason },
}

/// No `Debug`: the first event carries the invitation's secret.
#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum PairEvent<'a> {
    Invitation {
        invitation: &'a str,
        endpoint: &'a str,
        server_leaf_sha256: &'a str,
        expires_at_unix_seconds: u64,
        expires_in_seconds: u64,
    },
    /// A joiner proved the secret and shows a code: type it.
    CodeNeeded,
    /// The line was not eight digits. It did not count as the attempt.
    CodeInvalid { tries_left: u8 },
    /// No joiner is waiting for a code yet; the line was dropped.
    CodeNotExpected,
    /// The certificate is issued and enrolled, durably.
    Enrolled {
        label: &'a str,
        fingerprint_sha256: &'a str,
    },
    /// Always the last line.
    Finished(Outcome),
}

impl PairEvent<'_> {
    /// The JSON line, without its newline.
    pub fn line(&self) -> Zeroizing<Vec<u8>> {
        #[derive(Serialize)]
        struct Line<'a, 'b> {
            version: u8,
            #[serde(flatten)]
            event: &'a PairEvent<'b>,
        }
        // Room for the longest event: growing would leave a copy behind.
        let mut line = Zeroizing::new(Vec::with_capacity(1024));
        serde_json::to_writer(
            &mut *line,
            &Line {
                version: 1,
                event: self,
            },
        )
        .expect("an event is always serializable");
        line
    }
}
