use super::*;
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        n @ 0..=0x7f => out.push(u8::try_from(n).unwrap()),
        n @ 0x80..=0xff => out.extend([0x81, u8::try_from(n).unwrap()]),
        n => out.extend([
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]),
    }
    out.extend_from_slice(contents);
    out
}

fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}

fn common_name(tag: u8, value: &[u8]) -> Vec<u8> {
    tlv(
        SEQUENCE,
        &tlv(
            SET,
            &tlv(
                SEQUENCE,
                &cat(&[tlv(OID, OID_COMMON_NAME), tlv(tag, value)]),
            ),
        ),
    )
}

/// A P-256 request built and signed here, with the parts a test wants to vary.
pub(crate) struct P256Request {
    subject: Vec<u8>,
    attributes: Vec<u8>,
    signature_algorithm: Vec<u8>,
    key: EcdsaKeyPair,
}

impl P256Request {
    pub(crate) fn new() -> Self {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// A request for a key the test keeps (to use its certificate afterwards).
    pub(crate) fn from_pkcs8(pkcs8: &[u8]) -> Self {
        let rng = SystemRandom::new();
        Self {
            subject: common_name(UTF8_STRING, b"Mac operator"),
            attributes: tlv(ATTRIBUTES, &[]),
            signature_algorithm: tlv(SEQUENCE, &tlv(OID, OID_ECDSA_SHA256)),
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng).unwrap(),
        }
    }

    fn info(&self) -> Vec<u8> {
        let spki = tlv(
            SEQUENCE,
            &cat(&[
                tlv(
                    SEQUENCE,
                    &cat(&[tlv(OID, OID_EC_PUBLIC_KEY), tlv(OID, OID_PRIME256V1)]),
                ),
                tlv(
                    BIT_STRING,
                    &cat(&[vec![0], self.key.public_key().as_ref().to_vec()]),
                ),
            ]),
        );
        tlv(
            SEQUENCE,
            &cat(&[
                tlv(INTEGER, &[0]),
                self.subject.clone(),
                spki,
                self.attributes.clone(),
            ]),
        )
    }

    pub(crate) fn der(&self) -> Vec<u8> {
        let info = self.info();
        let signature = self.key.sign(&SystemRandom::new(), &info).unwrap();
        tlv(
            SEQUENCE,
            &cat(&[
                info,
                self.signature_algorithm.clone(),
                tlv(BIT_STRING, &cat(&[vec![0], signature.as_ref().to_vec()])),
            ]),
        )
    }
}

#[test]
fn accepts_a_p256_request_with_one_printable_common_name() {
    let request = P256Request::new();
    assert_eq!(
        parse_companion_csr(&request.der()),
        Ok(CompanionCsr {
            key: CsrKey::P256,
            common_name: "Mac operator".into()
        })
    );
    let printable = P256Request {
        subject: common_name(PRINTABLE_STRING, b"Mac-2"),
        ..P256Request::new()
    };
    assert_eq!(
        parse_companion_csr(&printable.der()).unwrap().common_name,
        "Mac-2"
    );
}

#[test]
fn refuses_attributes_and_requested_extensions() {
    // extensionRequest (1.2.840.113549.1.9.14) asking for basicConstraints CA:TRUE.
    let extension_request = tlv(
        SEQUENCE,
        &cat(&[
            tlv(OID, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e]),
            tlv(
                SET,
                &tlv(SEQUENCE, &tlv(SEQUENCE, &[0x06, 0x03, 0x55, 0x1d, 0x13])),
            ),
        ]),
    );
    let request = P256Request {
        attributes: tlv(ATTRIBUTES, &extension_request),
        ..P256Request::new()
    };
    assert_eq!(
        parse_companion_csr(&request.der()),
        Err(CsrError::Attributes)
    );
    // Omitting the attributes field entirely is not DER PKCS#10 either.
    let request = P256Request {
        attributes: Vec::new(),
        ..P256Request::new()
    };
    assert_eq!(
        parse_companion_csr(&request.der()),
        Err(CsrError::Malformed)
    );
}

#[test]
fn refuses_other_subjects() {
    let two_rdns = tlv(
        SEQUENCE,
        &cat(&[
            common_name(UTF8_STRING, b"a")[2..].to_vec(),
            common_name(UTF8_STRING, b"b")[2..].to_vec(),
        ]),
    );
    for subject in [
        tlv(SEQUENCE, &[]),
        two_rdns,
        common_name(UTF8_STRING, b""),
        common_name(UTF8_STRING, &[b'a'; 65]),
        common_name(UTF8_STRING, "Mac\u{e9}".as_bytes()),
        common_name(UTF8_STRING, b"line\nbreak"),
        common_name(0x16, b"ia5"),
    ] {
        let request = P256Request {
            subject,
            ..P256Request::new()
        };
        assert_eq!(parse_companion_csr(&request.der()), Err(CsrError::Subject));
    }
}

#[test]
fn refuses_a_bad_signature_a_wrong_algorithm_and_malformed_der() {
    let request = P256Request::new();
    let mut der = request.der();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    assert_eq!(parse_companion_csr(&der), Err(CsrError::Signature));
    // Signed by a different key than the one in the request.
    let other = P256Request::new();
    let info = request.info();
    let forged = tlv(
        SEQUENCE,
        &cat(&[
            info.clone(),
            request.signature_algorithm.clone(),
            tlv(
                BIT_STRING,
                &cat(&[
                    vec![0],
                    other
                        .key
                        .sign(&SystemRandom::new(), &info)
                        .unwrap()
                        .as_ref()
                        .to_vec(),
                ]),
            ),
        ]),
    );
    assert_eq!(parse_companion_csr(&forged), Err(CsrError::Signature));
    let rsa_algorithm = P256Request {
        signature_algorithm: tlv(
            SEQUENCE,
            &cat(&[tlv(OID, OID_SHA256_WITH_RSA), tlv(NULL, &[])]),
        ),
        ..P256Request::new()
    };
    assert_eq!(
        parse_companion_csr(&rsa_algorithm.der()),
        Err(CsrError::SignatureAlgorithm)
    );
    let good = P256Request::new().der();
    let mut trailing = good.clone();
    trailing.push(0);
    for bad in [
        Vec::new(),
        vec![0x30],
        trailing,
        good[..good.len() - 1].to_vec(),
        vec![0x30; MAX_CSR_BYTES + 1],
        // A long-form length where the short form fits is not DER.
        cat(&[vec![0x30, 0x81, 0x03], vec![0x02, 0x01, 0x00]]),
    ] {
        assert_eq!(parse_companion_csr(&bad), Err(CsrError::Malformed));
    }
}

fn openssl() -> Option<std::path::PathBuf> {
    [
        "/usr/bin/openssl",
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
    ]
    .into_iter()
    .map(std::path::PathBuf::from)
    .find(|path| path.exists())
}

/// A request made by the system openssl, as a companion on another platform would.
pub(crate) fn openssl_csr(openssl: &std::path::Path, key: &str, subject: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(openssl)
        .args(["req", "-new", "-newkey", key, "-nodes", "-subj", subject])
        .args(["-keyout", "key.pem", "-outform", "DER", "-out", "csr.der"])
        .current_dir(dir.path())
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(dir.path().join("csr.der")).unwrap()
}

#[test]
fn accepts_openssl_rsa_3072_and_refuses_other_rsa_sizes() {
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    let rsa = openssl_csr(&openssl, "rsa:3072", "/CN=Mac operator");
    assert_eq!(
        parse_companion_csr(&rsa),
        Ok(CompanionCsr {
            key: CsrKey::Rsa3072,
            common_name: "Mac operator".into()
        })
    );
    assert_eq!(
        parse_companion_csr(&openssl_csr(&openssl, "rsa:2048", "/CN=Mac operator")),
        Err(CsrError::KeyType)
    );
    assert_eq!(
        parse_companion_csr(&openssl_csr(&openssl, "rsa:3072", "/O=Org/CN=Mac operator")),
        Err(CsrError::Subject)
    );
    assert!(csr_pem(&rsa).starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
}

/// The companion core builds its request (#107 P5, `companion/rust/src/setup/csr.rs`)
/// and commits one; the provider must admit exactly that shape.
#[test]
fn the_companion_setup_request_is_admitted() {
    let der = include_bytes!("../../companion/fixtures/setup-csr-p256.der");
    assert_eq!(
        parse_companion_csr(der),
        Ok(CompanionCsr {
            key: CsrKey::P256,
            common_name: "Mac setup test".into(),
        })
    );
}
