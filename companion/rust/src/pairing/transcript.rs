//! The provider's `access::pairing::transcript`, byte for byte; both are held
//! to `companion/fixtures/pairing-v1.json`. The joiner commits to its nonce
//! before it sees the provider's and opens it after, so that nobody in between
//! can search for keys whose codes agree.
use super::invitation::Invitation;
use crate::provider::keyed::{self, field};
use hmac::Mac;
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"vaultwarden-access/pair/v1\0";

pub(crate) fn commitment(joiner_nonce: &[u8; 32]) -> [u8; 32] {
    let mut out = DOMAIN.to_vec();
    field(&mut out, b"commitment");
    field(&mut out, joiner_nonce);
    Sha256::digest(&out).into()
}
pub(crate) fn join(invitation: &Invitation, csr: &[u8], commitment: &[u8; 32]) -> Vec<u8> {
    let mut out = DOMAIN.to_vec();
    field(&mut out, invitation.endpoint().as_bytes());
    field(&mut out, &invitation.pin);
    field(&mut out, &invitation.id);
    field(&mut out, &invitation.expires_at_unix_seconds.to_be_bytes());
    field(&mut out, csr);
    field(&mut out, commitment);
    out
}
pub(crate) fn full(join: &[u8], label: &str, provider_nonce: &[u8; 32]) -> Vec<u8> {
    let mut out = join.to_vec();
    field(&mut out, label.as_bytes());
    field(&mut out, provider_nonce);
    out
}
pub(crate) fn code_hash(full: &[u8], joiner_nonce: &[u8; 32]) -> [u8; 32] {
    let mut out = full.to_vec();
    field(&mut out, joiner_nonce);
    Sha256::digest(&out).into()
}
pub(crate) fn join_mac(invitation: &Invitation, join: &[u8]) -> [u8; 32] {
    let mut mac = keyed::hmac(DOMAIN, &invitation.secret, &invitation.id, "join");
    mac.update(join);
    mac.finalize().into_bytes().into()
}
/// Constant time, through the HMAC implementation.
pub(crate) fn verify_provider(invitation: &Invitation, full: &[u8], tag: &[u8]) -> bool {
    let mut mac = keyed::hmac(DOMAIN, &invitation.secret, &invitation.id, "provider");
    mac.update(full);
    mac.verify_slice(tag).is_ok()
}
/// The bearer proof of one later message (`status`, `received`).
pub(crate) fn token(invitation: &Invitation, action: &str, code_hash: &[u8; 32]) -> [u8; 32] {
    let mut mac = keyed::hmac(DOMAIN, &invitation.secret, &invitation.id, "control");
    mac.update(&keyed::control_message(DOMAIN, action, code_hash));
    mac.finalize().into_bytes().into()
}
pub(crate) fn code(invitation: &Invitation, code_hash: &[u8; 32]) -> String {
    keyed::comparison_code(DOMAIN, &invitation.secret, &invitation.id, code_hash)
}
