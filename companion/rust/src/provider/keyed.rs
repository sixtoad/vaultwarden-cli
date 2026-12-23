//! The #59 construction (docs/guided-enrollment.md) under an explicit domain:
//! guided enrollment and pairing share it, never a key or a code.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub(crate) fn field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend((value.len() as u32).to_be_bytes());
    out.extend(value);
}
pub(crate) fn hmac(domain: &[u8], secret: &[u8; 32], id: &[u8], purpose: &str) -> Hmac<Sha256> {
    let mut info = domain.to_vec();
    info.extend(purpose.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(id), secret)
        .expand(&info, key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("HMAC accepts any key length")
}
pub(crate) fn control_message(domain: &[u8], action: &str, hash: &[u8; 32]) -> Vec<u8> {
    let mut out = domain.to_vec();
    field(&mut out, action.as_bytes());
    field(&mut out, hash);
    out
}
/// Eight decimal digits, `1234-5678`.
pub(crate) fn comparison_code(
    domain: &[u8],
    secret: &[u8; 32],
    id: &[u8],
    hash: &[u8; 32],
) -> String {
    let mut info = domain.to_vec();
    info.extend(b"comparison-code");
    info.extend(id);
    let mut okm = Zeroizing::new([0u8; 8]);
    hkdf::Hkdf::<Sha256>::new(Some(hash), secret)
        .expand(&info, okm.as_mut())
        .expect("8 bytes is a valid HKDF-SHA256 output length");
    let value = u64::from_be_bytes(*okm) % 100_000_000;
    format!("{:04}-{:04}", value / 10_000, value % 10_000)
}
