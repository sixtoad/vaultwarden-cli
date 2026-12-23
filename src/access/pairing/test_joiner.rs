//! The joining half, for the provider's tests. The companion's own is
//! `companion/rust/src/provider/pairing`; `companion/fixtures/pairing-v1.json`
//! pins both to the same bytes.
use super::invitation::Invitation;
use super::transcript;
use crate::access::enrollment::{b64, decode_fixed};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub(crate) fn parse(text: &str) -> Invitation {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let payload = URL_SAFE_NO_PAD
        .decode(text.strip_prefix("vwp1.").unwrap())
        .unwrap();
    Invitation::new(
        payload[..32].try_into().unwrap(),
        payload[32..48].try_into().unwrap(),
        Zeroizing::new(payload[48..80].try_into().unwrap()),
        u64::from_be_bytes(payload[80..88].try_into().unwrap()),
        String::from_utf8(payload[88..].to_vec()).unwrap(),
    )
}

pub(crate) struct TestJoiner {
    pub(crate) invitation: Invitation,
    pub(crate) csr: Vec<u8>,
    pub(crate) nonce: [u8; 32],
    hash: Option<[u8; 32]>,
}

impl TestJoiner {
    pub(crate) fn new(invitation: &str, csr: Vec<u8>, nonce: [u8; 32]) -> Self {
        Self {
            invitation: parse(invitation),
            csr,
            nonce,
            hash: None,
        }
    }

    fn proof(&self) -> Vec<u8> {
        let commitment = transcript::commitment(&self.nonce);
        transcript::join(&self.invitation, &self.csr, &commitment)
    }

    pub(crate) fn join(&self) -> Value {
        json!({
            "command": "pair_join",
            "version": 1,
            "invitation_id": b64(&self.invitation.id),
            "csr": b64(&self.csr),
            "commitment": b64(&transcript::commitment(&self.nonce)),
            "mac": b64(&transcript::join_mac(&self.invitation, &self.proof())),
        })
    }

    /// Checks the provider's proof; the code it then shows.
    pub(crate) fn joined(&mut self, reply: &Value) -> String {
        assert_eq!(reply["result"], "joined", "{reply}");
        let nonce = decode_fixed(reply["provider_nonce"].as_str().unwrap()).unwrap();
        let full = transcript::full(&self.proof(), reply["label"].as_str().unwrap(), &nonce);
        assert_eq!(
            reply["provider_mac"],
            b64(&transcript::provider_mac(&self.invitation, &full))
        );
        let hash = transcript::code_hash(&full, &self.nonce);
        self.hash = Some(hash);
        transcript::code(&self.invitation, &hash)
    }

    /// A cheat: goes on with a nonce it did not commit to, consistently.
    pub(crate) fn switch_nonce(&mut self, reply: &Value, nonce: [u8; 32]) {
        let provider_nonce = decode_fixed(reply["provider_nonce"].as_str().unwrap()).unwrap();
        let label = reply["label"].as_str().unwrap();
        let full = transcript::full(&self.proof(), label, &provider_nonce);
        self.nonce = nonce;
        self.hash = Some(transcript::code_hash(&full, &nonce));
    }

    fn later(&self, action: &str) -> Value {
        let hash = self.hash.expect("joined");
        json!({
            "command": format!("pair_{action}"),
            "version": 1,
            "invitation_id": b64(&self.invitation.id),
            "joiner_nonce": b64(&self.nonce),
            "token": b64(&transcript::token(&self.invitation, action, &hash)),
        })
    }
    pub(crate) fn status(&self) -> Value {
        self.later("status")
    }
    pub(crate) fn received(&self) -> Value {
        self.later("received")
    }
}

/// A well-formed code that is not `code`.
pub(crate) fn other_code(code: &str) -> String {
    let first = if code.starts_with('0') { '1' } else { '0' };
    format!("{first}{}", &code[1..])
}
