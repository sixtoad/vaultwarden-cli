//! The companion's certificate request (§7.2): a PKCS#10 request for the P-256
//! key the companion generated in its Keychain. The core builds the
//! `CertificationRequestInfo`; the platform signs it with the Keychain key
//! (ECDSA with SHA-256, DER signature) and the core assembles the request. The
//! shape is exactly what the provider's `csr.rs` admits: version 0, one RDN with
//! one printable common name, an `id-ecPublicKey`/`prime256v1` key, empty
//! attributes, `ecdsa-with-SHA256`.

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// The helper's and the provider's bound on a request (§7).
pub const MAX_CSR_BYTES: usize = 8192;
pub const MAX_LABEL: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrError {
    /// Not 65 bytes of an uncompressed SEC1 point (`04 || X || Y`).
    PublicKey,
    /// 1-64 printable ASCII characters, no leading or trailing space.
    Label,
    /// Not a DER `ECDSA-Sig-Value` (two positive INTEGERs).
    Signature,
    /// The info does not start with this module's own encoding.
    Info,
}

/// The helper's label rule (`CredentialRules.isLabel`).
pub fn valid_label(label: &str) -> bool {
    (1..=MAX_LABEL).contains(&label.len())
        && label.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !label.starts_with(' ')
        && !label.ends_with(' ')
}

/// DER TLV with the minimal length form the provider's reader requires.
pub(crate) fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(contents);
    out
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `CertificationRequestInfo` for `public_key` (SEC1 uncompressed) and `label`.
pub fn request_info(public_key: &[u8], label: &str) -> Result<Vec<u8>, CsrError> {
    if public_key.len() != 65 || public_key[0] != 0x04 {
        return Err(CsrError::PublicKey);
    }
    if !valid_label(label) {
        return Err(CsrError::Label);
    }
    let attribute = tlv(
        0x30,
        &concat(&[&tlv(0x06, OID_COMMON_NAME), &tlv(0x0c, label.as_bytes())]),
    );
    let subject = tlv(0x30, &tlv(0x31, &attribute));
    let algorithm = tlv(
        0x30,
        &concat(&[&tlv(0x06, OID_EC_PUBLIC_KEY), &tlv(0x06, OID_PRIME256V1)]),
    );
    let key = tlv(0x03, &concat(&[&[0], public_key]));
    let spki = tlv(0x30, &concat(&[&algorithm, &key]));
    Ok(tlv(
        0x30,
        &concat(&[&tlv(0x02, &[0]), &subject, &spki, &tlv(0xa0, &[])]),
    ))
}

/// A DER INTEGER content: minimal and positive.
fn positive_integer(contents: &[u8]) -> bool {
    match contents {
        [] => false,
        [first, ..] if first & 0x80 != 0 => false,
        [0, second, ..] => second & 0x80 != 0,
        _ => true,
    }
}

/// Checks the shape of a DER `ECDSA-Sig-Value` of a P-256 signature.
fn valid_signature(signature: &[u8]) -> bool {
    let Some(contents) = strip(signature, 0x30) else {
        return false;
    };
    let Some((r, rest)) = split(contents, 0x02) else {
        return false;
    };
    let Some((s, rest)) = split(rest, 0x02) else {
        return false;
    };
    rest.is_empty() && positive_integer(r) && positive_integer(s) && r.len() <= 33 && s.len() <= 33
}

/// The contents of one short-form TLV of `tag` spanning all of `bytes`.
fn strip(bytes: &[u8], tag: u8) -> Option<&[u8]> {
    let (contents, rest) = split(bytes, tag)?;
    rest.is_empty().then_some(contents)
}

fn split(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    let (&length, rest) = rest.split_first()?;
    if first != tag || length > 0x7f || usize::from(length) > rest.len() {
        return None;
    }
    Some(rest.split_at(usize::from(length)))
}

/// The DER request: `info`, the ECDSA-with-SHA-256 algorithm, the signature.
pub fn assemble(info: &[u8], signature: &[u8]) -> Result<Vec<u8>, CsrError> {
    if info.first() != Some(&0x30) || info.len() > MAX_CSR_BYTES / 2 {
        return Err(CsrError::Info);
    }
    if !valid_signature(signature) {
        return Err(CsrError::Signature);
    }
    let algorithm = tlv(0x30, &tlv(0x06, OID_ECDSA_SHA256));
    let bits = tlv(0x03, &concat(&[&[0], signature]));
    let der = tlv(0x30, &concat(&[info, &algorithm, &bits]));
    if der.len() > MAX_CSR_BYTES {
        return Err(CsrError::Info);
    }
    Ok(der)
}
