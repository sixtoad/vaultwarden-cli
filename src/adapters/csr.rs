//! The companion's certificate signing request, as the provider accepts it for
//! `--companion-issue-and-enroll` (docs/design/macos-setup-helper.md §7, §7.2).
//!
//! Only one shape is accepted: a PKCS#10 request whose key is RSA-3072 or P-256,
//! whose subject is one common name of printable ASCII, which requests no
//! attribute at all (so no extension), and whose self-signature verifies
//! (SHA-256). The parse is a strict DER reader: definite minimal lengths, no
//! trailing bytes. It runs in the unprivileged provider, never in the root helper.

/// The decoded DER request is at most this long (the helper's bound too).
pub const MAX_CSR_BYTES: usize = 8192;
/// The common name the issued certificate copies from the request.
pub const MAX_SUBJECT_CHARS: usize = 64;

const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const ATTRIBUTES: u8 = 0xa0;

/// The key type of an accepted request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsrKey {
    Rsa3072,
    P256,
}

/// A request that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionCsr {
    pub key: CsrKey,
    pub common_name: String,
}

/// Why a request was refused; the provider reports only that it was invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CsrError {
    #[error("the request is not a DER PKCS#10 request of at most 8 KiB")]
    Malformed,
    #[error("the request's key is neither RSA-3072 nor P-256")]
    KeyType,
    #[error("the request's subject is not one printable common name")]
    Subject,
    #[error("the request asks for attributes or extensions")]
    Attributes,
    #[error("the request's signature algorithm does not match its key")]
    SignatureAlgorithm,
    #[error("the request's signature does not verify")]
    Signature,
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// One TLV with the expected tag: (the whole TLV, its contents).
    fn read(&mut self, tag: u8) -> Result<(&'a [u8], &'a [u8]), CsrError> {
        let bytes = self.bytes;
        if bytes.len() < 2 || bytes[0] != tag {
            return Err(CsrError::Malformed);
        }
        let (length, header) = match bytes[1] {
            short @ 0..=0x7f => (usize::from(short), 2),
            0x81 => match bytes.get(2) {
                Some(&long) if long >= 0x80 => (usize::from(long), 3),
                _ => return Err(CsrError::Malformed),
            },
            0x82 => match (bytes.get(2), bytes.get(3)) {
                (Some(&high), Some(&low)) if high != 0 => {
                    (usize::from(high) << 8 | usize::from(low), 4)
                }
                _ => return Err(CsrError::Malformed),
            },
            _ => return Err(CsrError::Malformed),
        };
        let end = header + length;
        if end > bytes.len() {
            return Err(CsrError::Malformed);
        }
        self.bytes = &bytes[end..];
        Ok((&bytes[..end], &bytes[header..end]))
    }

    fn contents(&mut self, tag: u8) -> Result<Reader<'a>, CsrError> {
        self.read(tag).map(|(_, contents)| Reader::new(contents))
    }

    fn finish(&self) -> Result<(), CsrError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(CsrError::Malformed)
        }
    }
}

/// Validate a DER request: shape, key, subject, no attributes, then the signature.
pub fn parse_companion_csr(der: &[u8]) -> Result<CompanionCsr, CsrError> {
    if der.is_empty() || der.len() > MAX_CSR_BYTES {
        return Err(CsrError::Malformed);
    }
    let mut outer = Reader::new(der);
    let mut request = outer.contents(SEQUENCE)?;
    outer.finish()?;
    let (info_der, info) = request.read(SEQUENCE)?;
    let mut signature_algorithm = request.contents(SEQUENCE)?;
    let signature = bit_string(request.read(BIT_STRING)?.1)?;
    request.finish()?;

    let mut info = Reader::new(info);
    if info.read(INTEGER)?.1 != [0] {
        return Err(CsrError::Malformed);
    }
    let common_name = subject(info.contents(SEQUENCE)?)?;
    let (key, public_key) = subject_public_key(info.contents(SEQUENCE)?)?;
    if !info.read(ATTRIBUTES)?.1.is_empty() {
        return Err(CsrError::Attributes);
    }
    info.finish()?;

    let expected = match key {
        CsrKey::Rsa3072 => OID_SHA256_WITH_RSA,
        CsrKey::P256 => OID_ECDSA_SHA256,
    };
    if signature_algorithm.read(OID)?.1 != expected {
        return Err(CsrError::SignatureAlgorithm);
    }
    // sha256WithRSAEncryption carries NULL parameters (or none); ECDSA none.
    if key == CsrKey::Rsa3072 && !signature_algorithm.is_empty() {
        let (_, parameters) = signature_algorithm.read(NULL)?;
        if !parameters.is_empty() {
            return Err(CsrError::SignatureAlgorithm);
        }
    }
    signature_algorithm
        .finish()
        .map_err(|_error| CsrError::SignatureAlgorithm)?;

    let algorithm: &dyn ring::signature::VerificationAlgorithm = match key {
        CsrKey::Rsa3072 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        CsrKey::P256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
    };
    ring::signature::UnparsedPublicKey::new(algorithm, public_key)
        .verify(info_der, signature)
        .map_err(|_error| CsrError::Signature)?;
    Ok(CompanionCsr { key, common_name })
}

/// The contents of a BIT STRING with no unused bits.
fn bit_string(contents: &[u8]) -> Result<&[u8], CsrError> {
    match contents.split_first() {
        Some((0, rest)) => Ok(rest),
        _ => Err(CsrError::Malformed),
    }
}

/// Exactly one RDN holding exactly one common name of 1-64 printable ASCII characters.
fn subject(mut name: Reader<'_>) -> Result<String, CsrError> {
    let mut rdn = name.contents(SET).map_err(|_error| CsrError::Subject)?;
    name.finish().map_err(|_error| CsrError::Subject)?;
    let mut attribute = rdn.contents(SEQUENCE).map_err(|_error| CsrError::Subject)?;
    rdn.finish().map_err(|_error| CsrError::Subject)?;
    if attribute.read(OID).map_err(|_error| CsrError::Subject)?.1 != OID_COMMON_NAME {
        return Err(CsrError::Subject);
    }
    let value = attribute
        .read(UTF8_STRING)
        .or_else(|_error| attribute.read(PRINTABLE_STRING))
        .map_err(|_error| CsrError::Subject)?
        .1;
    attribute.finish().map_err(|_error| CsrError::Subject)?;
    if value.is_empty()
        || value.len() > MAX_SUBJECT_CHARS
        || !value.iter().all(|b| (0x20..=0x7e).contains(b))
    {
        return Err(CsrError::Subject);
    }
    String::from_utf8(value.to_vec()).map_err(|_error| CsrError::Subject)
}

/// (key type, the bytes ring verifies with): RSAPublicKey DER or the SEC1 point.
fn subject_public_key(mut spki: Reader<'_>) -> Result<(CsrKey, &[u8]), CsrError> {
    let mut algorithm = spki.contents(SEQUENCE)?;
    let key = bit_string(spki.read(BIT_STRING)?.1)?;
    spki.finish()?;
    let oid = algorithm.read(OID)?.1;
    if oid == OID_RSA_ENCRYPTION {
        if !algorithm.read(NULL)?.1.is_empty() {
            return Err(CsrError::KeyType);
        }
        algorithm.finish()?;
        let mut rsa = Reader::new(key);
        let mut fields = rsa.contents(SEQUENCE)?;
        rsa.finish()?;
        let modulus = fields.read(INTEGER)?.1;
        fields.read(INTEGER)?;
        fields.finish()?;
        // A positive 3072-bit modulus: a zero sign byte, then 384 bytes with the top bit set.
        if modulus.len() != 385 || modulus[0] != 0 || modulus[1] & 0x80 == 0 {
            return Err(CsrError::KeyType);
        }
        Ok((CsrKey::Rsa3072, key))
    } else if oid == OID_EC_PUBLIC_KEY {
        if algorithm.read(OID)?.1 != OID_PRIME256V1 {
            return Err(CsrError::KeyType);
        }
        algorithm.finish()?;
        if key.len() != 65 || key[0] != 0x04 {
            return Err(CsrError::KeyType);
        }
        Ok((CsrKey::P256, key))
    } else {
        Err(CsrError::KeyType)
    }
}

/// The PEM form openssl reads (`-----BEGIN CERTIFICATE REQUEST-----`).
pub fn csr_pem(der: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE REQUEST-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE REQUEST-----\n");
    pem
}

#[cfg(test)]
#[path = "csr_tests.rs"]
pub(crate) mod tests;
