use super::csr::{assemble, request_info, valid_label, CsrError, MAX_CSR_BYTES};
use p256::ecdsa::{signature::Signer, signature::Verifier, Signature, SigningKey, VerifyingKey};

/// A throwaway test scalar (never a real key). RFC 6979 makes the signature, and
/// so the fixture, deterministic.
fn key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}

fn public(key: &SigningKey) -> Vec<u8> {
    VerifyingKey::from(key)
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}

fn build(label: &str) -> Vec<u8> {
    let key = key();
    let info = request_info(&public(&key), label).unwrap();
    let signature: Signature = key.sign(&info);
    assemble(&info, signature.to_der().as_bytes()).unwrap()
}

/// The fixture the provider's own parser reads (`src/adapters/csr_tests.rs`):
/// this core's request must be what the provider admits.
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fixtures/setup-csr-p256.der"
);

#[test]
fn the_request_is_the_committed_fixture() {
    let der = build("Mac setup test");
    if std::env::var_os("SETUP_CSR_FIXTURE_WRITE").is_some() {
        std::fs::write(FIXTURE, &der).unwrap();
    }
    assert_eq!(std::fs::read(FIXTURE).unwrap(), der);
}

#[test]
fn the_signature_covers_the_info_and_the_shape_is_pkcs10() {
    let key = key();
    let info = request_info(&public(&key), "Mac").unwrap();
    let signature: Signature = key.sign(&info);
    let der = assemble(&info, signature.to_der().as_bytes()).unwrap();
    assert!(der.len() <= MAX_CSR_BYTES);
    // SEQUENCE (0x81 length form: over 127 bytes) { info, SEQUENCE { ecdsa-with-SHA256 }, BIT STRING { 0, sig } }
    assert_eq!(&der[..2], &[0x30, 0x81]);
    assert_eq!(usize::from(der[2]), der.len() - 3);
    let body = &der[3..];
    assert_eq!(&body[..info.len()], info.as_slice());
    let algorithm = &body[info.len()..info.len() + 12];
    assert_eq!(
        algorithm,
        &[0x30, 10, 0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
    );
    let bits = &body[info.len() + 12..];
    assert_eq!(bits[0], 0x03);
    assert_eq!(bits[2], 0);
    let parsed = Signature::from_der(&bits[3..]).unwrap();
    VerifyingKey::from(&key).verify(&info, &parsed).unwrap();
    // The info: version 0, the common name as a UTF8String, empty attributes.
    assert!(info.windows(5).any(|w| w == [0x0c, 3, b'M', b'a', b'c']));
    assert!(info.ends_with(&[0xa0, 0]));
    assert!(info.windows(3).any(|w| w == [0x02, 1, 0]));
}

#[test]
fn long_labels_use_the_minimal_length_form() {
    let key = key();
    let info = request_info(&public(&key), &"L".repeat(64)).unwrap();
    // The info is over 127 bytes, so its length takes the 0x81 form.
    assert_eq!(&info[..2], &[0x30, 0x81]);
    let signature: Signature = key.sign(&info);
    let der = assemble(&info, signature.to_der().as_bytes()).unwrap();
    // The request is over 255 bytes: the 0x82 form.
    assert_eq!(&der[..2], &[0x30, 0x82]);
    assert_eq!(
        usize::from(der[2]) << 8 | usize::from(der[3]),
        der.len() - 4
    );
}

#[test]
fn invalid_keys_labels_and_signatures_are_refused() {
    let point = public(&key());
    assert_eq!(request_info(&point[1..], "Mac"), Err(CsrError::PublicKey));
    let mut compressed = point.clone();
    compressed[0] = 0x02;
    assert_eq!(request_info(&compressed, "Mac"), Err(CsrError::PublicKey));
    for label in ["", " Mac", "Mac ", "Ma\nc", "Mäc", &"x".repeat(65)] {
        assert!(!valid_label(label), "{label:?}");
        assert_eq!(request_info(&point, label), Err(CsrError::Label));
    }
    assert!(valid_label("Sixto's Mac mini"));
    let info = request_info(&point, "Mac").unwrap();
    for signature in [
        vec![],
        vec![0x30, 0],
        vec![0x30, 3, 0x02, 1, 0x80],
        vec![0x30, 6, 0x02, 1, 1, 0x02, 1, 1, 0],
        vec![0x30, 7, 0x02, 2, 0, 1, 0x02, 1, 1],
        vec![0x31, 6, 0x02, 1, 1, 0x02, 1, 1],
    ] {
        assert_eq!(
            assemble(&info, &signature),
            Err(CsrError::Signature),
            "{signature:?}"
        );
    }
    assert_eq!(
        assemble(&info, &[0x30, 6, 0x02, 1, 1, 0x02, 1, 1]).map(|_| ()),
        Ok(())
    );
    assert_eq!(
        assemble(&[0x31, 0], &[0x30, 6, 0x02, 1, 1, 0x02, 1, 1]),
        Err(CsrError::Info)
    );
}
