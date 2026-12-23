//! What each side proves, and the code. #59's construction under its own domain.
//!
//! ```text
//! T_join = domain, endpoint, pin, id, expiry, request, commitment
//! T_full = T_join, label, provider_nonce
//! T_code = T_full, joiner_nonce
//! ```
//!
//! The joiner commits to its nonce before it sees the provider's, and opens it
//! after. Without that, somebody who holds a stolen invitation and sits between
//! both ends could try keys offline until the two 8-digit codes agree.
use super::invitation::Invitation;
use crate::access::enrollment::transcript::{field, hash, keyed};
use hmac::Mac;

pub(crate) const DOMAIN: &[u8] = b"vaultwarden-access/pair/v1\0";
const JOIN: &str = "join";
const PROVIDER: &str = "provider";
const CONTROL: &str = "control";
pub(crate) const STATUS: &str = "status";
pub(crate) const RECEIVED: &str = "received";

pub(crate) fn commitment(joiner_nonce: &[u8; 32]) -> [u8; 32] {
    let mut out = DOMAIN.to_vec();
    field(&mut out, b"commitment");
    field(&mut out, joiner_nonce);
    hash(&out)
}

pub(crate) fn join(invitation: &Invitation, csr: &[u8], commitment: &[u8; 32]) -> Vec<u8> {
    let mut out = DOMAIN.to_vec();
    field(&mut out, invitation.endpoint.as_bytes());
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

/// The hash that the code and every later token are derived from.
pub(crate) fn code_hash(full: &[u8], joiner_nonce: &[u8; 32]) -> [u8; 32] {
    let mut out = full.to_vec();
    field(&mut out, joiner_nonce);
    hash(&out)
}

/// Constant time, through the HMAC implementation.
pub(crate) fn verify_join(invitation: &Invitation, join: &[u8], tag: &[u8]) -> bool {
    keyed::hmac(DOMAIN, &invitation.secret, &invitation.id, JOIN, join)
        .verify_slice(tag)
        .is_ok()
}

pub(crate) fn provider_mac(invitation: &Invitation, full: &[u8]) -> [u8; 32] {
    keyed::hmac(DOMAIN, &invitation.secret, &invitation.id, PROVIDER, full)
        .finalize()
        .into_bytes()
        .into()
}

/// Whether `tag` is the token of `action` in this session. Constant time.
pub(crate) fn verify_token(
    invitation: &Invitation,
    action: &str,
    code_hash: &[u8; 32],
    tag: &[u8],
) -> bool {
    let message = keyed::control_message(DOMAIN, action, code_hash);
    keyed::hmac(
        DOMAIN,
        &invitation.secret,
        &invitation.id,
        CONTROL,
        &message,
    )
    .verify_slice(tag)
    .is_ok()
}

pub(crate) fn code(invitation: &Invitation, code_hash: &[u8; 32]) -> String {
    keyed::comparison_code(DOMAIN, &invitation.secret, &invitation.id, code_hash)
}

/// The joiner's two tags, for the test joiner only.
#[cfg(test)]
pub(crate) fn join_mac(invitation: &Invitation, join: &[u8]) -> [u8; 32] {
    keyed::hmac(DOMAIN, &invitation.secret, &invitation.id, JOIN, join)
        .finalize()
        .into_bytes()
        .into()
}

#[cfg(test)]
pub(crate) fn token(invitation: &Invitation, action: &str, code_hash: &[u8; 32]) -> [u8; 32] {
    let message = keyed::control_message(DOMAIN, action, code_hash);
    keyed::hmac(
        DOMAIN,
        &invitation.secret,
        &invitation.id,
        CONTROL,
        &message,
    )
    .finalize()
    .into_bytes()
    .into()
}
