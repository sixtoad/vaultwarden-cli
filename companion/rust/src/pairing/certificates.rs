//! What must hold before the companion keeps anything (§9.3 step 5): the
//! certificate is for the key of its own request and usable against the client
//! CA, and the pinned server leaf chains to the server CA for the host it will
//! connect to, as every later connection will require.
use super::joiner::Issued;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::RootCertStore;
use std::sync::Arc;
use std::time::Duration;

/// The certificate is valid from the provider's "now", and this computer's
/// clock may be a little behind it.
const CLOCK_SKEW: Duration = Duration::from_secs(600);

/// `now` is the time since the Unix epoch.
pub fn verify(issued: &Issued, csr: &[u8], server_leaf: &[u8], host: &str, now: Duration) -> bool {
    check(issued, csr, server_leaf, host, now).is_some()
}

fn check(issued: &Issued, csr: &[u8], server_leaf: &[u8], host: &str, now: Duration) -> Option<()> {
    let certificate = CertificateDer::from(issued.certificate.as_slice());
    let key = ParsedCertificate::try_from(&certificate)
        .ok()?
        .subject_public_key_info();
    if request_key(csr)? != key.as_ref() {
        return None;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let times = [now, now + CLOCK_SKEW].map(UnixTime::since_unix_epoch);

    let client = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots(&issued.client_ca)?,
        provider.clone(),
    )
    .build()
    .ok()?;
    times
        .iter()
        .find_map(|at| client.verify_client_cert(&certificate, &[], *at).ok())?;

    let server = rustls::client::WebPkiServerVerifier::builder_with_provider(
        roots(&issued.server_ca)?,
        provider,
    )
    .build()
    .ok()?;
    let name = ServerName::try_from(host.to_owned()).ok()?;
    let leaf = CertificateDer::from(server_leaf);
    times
        .iter()
        .find_map(|at| server.verify_server_cert(&leaf, &[], &name, &[], *at).ok())
        .map(drop)
}

fn roots(ca: &[u8]) -> Option<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).ok()?;
    Some(Arc::new(roots))
}

/// The `SubjectPublicKeyInfo` of a DER certificate request.
fn request_key(csr: &[u8]) -> Option<&[u8]> {
    let (request, rest) = contents(csr, 0x30)?;
    let (info, _) = contents(request, 0x30)?;
    let (_version, after_version) = contents(info, 0x02)?;
    let (_subject, after_subject) = contents(after_version, 0x30)?;
    let (_key, after_key) = contents(after_subject, 0x30)?;
    rest.is_empty()
        .then(|| &after_subject[..after_subject.len() - after_key.len()])
}

/// The contents of the first TLV, which must have `tag`, and what follows it.
fn contents(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&[first, length], rest) = bytes.split_first_chunk::<2>()?;
    let (length, rest) = match length {
        0..=0x7f => (usize::from(length), rest),
        0x81 => rest
            .split_first()
            .map(|(n, rest)| (usize::from(*n), rest))?,
        0x82 => rest
            .split_first_chunk::<2>()
            .map(|(n, rest)| (usize::from(u16::from_be_bytes(*n)), rest))?,
        _ => return None,
    };
    (first == tag).then_some(())?;
    rest.split_at_checked(length)
}

#[cfg(test)]
#[path = "certificates_tests.rs"]
pub(crate) mod tests;
