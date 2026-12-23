//! With the repository's synthetic certificates (they expire in 2036).
use super::*;
use crate::setup::csr::tlv;
use rustls::pki_types::pem::PemObject;

pub(crate) const CLIENT: &[u8] = include_bytes!("../../../../tests/companion-tls/client.pem");
const OTHER: &[u8] = include_bytes!("../../../../tests/companion-tls/other.pem");
pub(crate) const CLIENT_CA: &[u8] = include_bytes!("../../../../tests/companion-tls/ca.pem");
pub(crate) const SERVER: &[u8] =
    include_bytes!("../../../../tests/fixtures/provider-tls/server.pem");
pub(crate) const SERVER_CA: &[u8] =
    include_bytes!("../../../../tests/fixtures/provider-tls/ca.pem");

pub(crate) fn der(pem: &[u8]) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem).unwrap().to_vec()
}
/// A request with the certificate's key. Its signature is the provider's to
/// check, so it is only a placeholder here.
pub(crate) fn request_for(certificate: &[u8]) -> Vec<u8> {
    let certificate = CertificateDer::from(der(certificate));
    let key = ParsedCertificate::try_from(&certificate)
        .unwrap()
        .subject_public_key_info();
    let info = [
        &tlv(0x02, &[0])[..],
        &tlv(0x30, &[]),
        key.as_ref(),
        &tlv(0xa0, &[]),
    ];
    let info = tlv(0x30, &info.concat());
    tlv(0x30, &[&info[..], &tlv(0x30, &[]), &tlv(3, &[0])].concat())
}
pub(crate) fn issued() -> Issued {
    Issued {
        certificate: der(CLIENT),
        client_ca: der(CLIENT_CA),
        server_ca: der(SERVER_CA),
    }
}
const NOW: Duration = Duration::from_secs(1_798_000_000);

fn accepted(issued: &Issued, csr: &[u8], leaf: &[u8], host: &str, now: Duration) -> bool {
    verify(issued, csr, leaf, host, now)
}

#[test]
fn the_certificate_is_for_this_key_and_both_chains_hold() {
    let csr = request_for(CLIENT);
    let leaf = der(SERVER);
    assert!(accepted(&issued(), &csr, &leaf, "127.0.0.1", NOW));

    // Another key's certificate, though the same CA signed it.
    assert!(!accepted(
        &issued(),
        &request_for(OTHER),
        &leaf,
        "127.0.0.1",
        NOW
    ));
    let with = |change: &dyn Fn(&mut Issued)| {
        let mut issued = issued();
        change(&mut issued);
        accepted(&issued, &csr, &leaf, "127.0.0.1", NOW)
    };
    assert!(!with(&|i| i.certificate = der(OTHER)));
    assert!(!with(&|i| i.certificate = vec![1, 2, 3]));
    assert!(!with(&|i| i.client_ca = der(SERVER_CA)));
    assert!(!with(&|i| i.client_ca = vec![0]));
    assert!(!with(&|i| i.server_ca = der(CLIENT_CA)));
    assert!(!with(&|i| i.server_ca = vec![0]));
    // The pinned leaf must be good for the host of later connections.
    assert!(!accepted(&issued(), &csr, &leaf, "10.0.0.5", NOW));
    assert!(!accepted(&issued(), &csr, &der(CLIENT), "127.0.0.1", NOW));
    assert!(!accepted(
        &issued(),
        b"not a request",
        &leaf,
        "127.0.0.1",
        NOW
    ));
}

#[test]
fn a_clock_a_little_behind_is_forgiven_and_a_wrong_one_is_not() {
    let csr = request_for(CLIENT);
    let leaf = der(SERVER);
    let at = |now: u64| {
        let now = Duration::from_secs(now);
        accepted(&issued(), &csr, &leaf, "127.0.0.1", now)
    };
    // The second at which the later of the two certificates becomes valid.
    let (mut early, mut late) = (0, NOW.as_secs());
    while late - early > 1 {
        let middle = early + (late - early) / 2;
        if at(middle) {
            late = middle;
        } else {
            early = middle;
        }
    }
    assert!(late > 1_600_000_000, "{late}");
    // `late` already uses the allowance: it is that much before the validity.
    assert!(at(late + 600));
    assert!(!at(late - 1));
    assert!(!at(4_000_000_000));
}

#[test]
fn a_request_is_read_within_its_bounds() {
    let csr = request_for(CLIENT);
    assert!(request_key(&csr).is_some());
    for end in 0..csr.len() {
        assert!(request_key(&csr[..end]).is_none(), "{end}");
    }
    let mut longer = csr.clone();
    longer.push(0);
    assert!(request_key(&longer).is_none());
    assert!(request_key(&[0x30, 0x84, 0, 0, 0, 1, 0]).is_none());
}
