use super::*;
use crate::adapters::csr::tests::{P256Request, openssl_csr};
use crate::adapters::provider_tls::provider_tls;
use crate::adapters::provider_tls::tests::{openssl, request, state_root};
use std::path::PathBuf;

/// A state root after `tls.create`: the companion CA and its key are in state.
fn state_with_tls() -> Option<(tempfile::TempDir, PathBuf, PathBuf)> {
    let openssl = openssl()?;
    let (dir, state) = state_root();
    provider_tls(&request(&state, openssl.clone())).unwrap();
    Some((dir, state, openssl))
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn issues_a_client_leaf_for_the_request_and_enrolls_it_without_administration() {
    use rustls::pki_types::{CertificateDer, UnixTime};
    let Some((_dir, state, openssl)) = state_with_tls() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    let before = names(&state);
    let issued =
        issue_and_enroll(&state, &openssl, &P256Request::new().der(), "Mac operator").unwrap();
    assert_eq!(
        issued.fingerprint_sha256,
        crate::adapters::provider_setup::sha256_hex(&issued.certificate_der)
    );
    // The leaf chains to the companion CA as the provider's client verifier sees it.
    let verifier =
        crate::adapters::companion_identity::verifier(&state.join(COMPANION_CA)).unwrap();
    verifier
        .verify_client_cert(
            &CertificateDer::from(issued.certificate_der.clone()),
            &[],
            UnixTime::now(),
        )
        .unwrap();
    let enrolled = crate::adapters::companion_identity::list(&state).unwrap();
    assert_eq!(enrolled.len(), 1);
    assert_eq!(enrolled[0].fingerprint, issued.fingerprint_sha256);
    assert_eq!(enrolled[0].label, "Mac operator");
    let registry = state.join(crate::adapters::companion_identity::STORE_FILE);
    assert!(!crate::adapters::companion_identity::administrator(
        &registry,
        &issued.fingerprint_sha256
    ));
    // Only the registry was added: no scratch, no certificate copy, no key.
    let mut expected = before;
    expected.push(crate::adapters::companion_identity::STORE_FILE.into());
    expected.sort();
    assert_eq!(names(&state), expected);
    assert_eq!(
        issued.json()["fingerprint_sha256"],
        issued.fingerprint_sha256
    );
    // An RSA-3072 request from openssl, as another client would make, works too,
    // and every issue is a new certificate (a new fingerprint).
    let rsa = issue_and_enroll(
        &state,
        &openssl,
        &openssl_csr(&openssl, "rsa:3072", "/CN=Second"),
        "Second",
    )
    .unwrap();
    assert_ne!(rsa.fingerprint_sha256, issued.fingerprint_sha256);
    assert_eq!(
        crate::adapters::companion_identity::list(&state)
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn refuses_bad_requests_labels_a_missing_ca_key_and_a_running_provider() {
    let Some((_dir, state, openssl)) = state_with_tls() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    let csr = P256Request::new().der();
    for label in [
        "",
        " lead",
        "trail ",
        "tab\there",
        "caf\u{e9}",
        &"x".repeat(65),
    ] {
        assert!(
            matches!(
                issue_and_enroll(&state, &openssl, &csr, label),
                Err(ProviderSetupError::Invalid(_))
            ),
            "{label:?}"
        );
    }
    let mut tampered = csr.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    for bad in [
        Vec::new(),
        tampered,
        openssl_csr(&openssl, "rsa:2048", "/CN=x"),
    ] {
        assert!(matches!(
            issue_and_enroll(&state, &openssl, &bad, "Mac"),
            Err(ProviderSetupError::Invalid(_))
        ));
    }
    let held = crate::adapters::companion_identity::stopped_provider(&state).unwrap();
    assert_eq!(
        issue_and_enroll(&state, &openssl, &csr, "Mac"),
        Err(ProviderSetupError::Running)
    );
    drop(held);
    std::fs::remove_file(state.join(COMPANION_CA_KEY)).unwrap();
    assert_eq!(
        issue_and_enroll(&state, &openssl, &csr, "Mac"),
        Err(ProviderSetupError::CompanionCaMissing)
    );
    assert!(
        !state
            .join(crate::adapters::companion_identity::STORE_FILE)
            .exists(),
        "nothing was enrolled"
    );
}

#[test]
fn an_error_after_the_registry_was_replaced_is_still_an_enrollment() {
    use crate::adapters::companion_identity::DIRECTORY_SYNC_FAILS;
    let Some((_dir, state, openssl)) = state_with_tls() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    DIRECTORY_SYNC_FAILS.set(true);
    let issued = issue_and_enroll(&state, &openssl, &P256Request::new().der(), "Mac");
    DIRECTORY_SYNC_FAILS.set(false);
    let enrolled = crate::adapters::companion_identity::list(&state).unwrap();
    assert_eq!(enrolled.len(), 1);
    assert_eq!(enrolled[0].fingerprint, issued.unwrap().fingerprint_sha256);

    // An earlier registry without it, one that cannot be read, and none.
    let registry = state.join(STORE_FILE);
    let error = |text: &str| {
        let error = enrolled_all_the_same(&state, &"a".repeat(64)).unwrap_err();
        assert!(error.to_string().contains(text), "{error}");
    };
    error("refused to enroll");
    std::fs::write(&registry, "{").unwrap();
    error(&"a".repeat(64));
    std::fs::remove_file(&registry).unwrap();
    error("refused to enroll");
}
