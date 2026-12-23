//! What is refused before an invitation exists. The state stays as it was.
use super::*;

fn refuse(provider: &Provider, request: &PairRequest) -> ProviderSetupError {
    let before = provider.files();
    let (_keys, input) = channel();
    let stop = AtomicBool::new(false);
    let result = pair(request, LIMITS, &input, &stop, &mut |_event| {
        panic!("nothing is shown")
    });
    assert_eq!(provider.files(), before);
    result.unwrap_err()
}

#[test]
fn a_running_provider_is_left_alone() {
    let provider = provider();
    let held = stopped_provider(&provider.state).unwrap();
    assert_eq!(
        refuse(&provider, &provider.request()),
        ProviderSetupError::Running
    );
    drop(held);
}

#[test]
fn addresses_and_labels_are_checked_first() {
    let provider = provider();
    let with = |change: &dyn Fn(&mut PairRequest)| {
        let mut request = provider.request();
        change(&mut request);
        refuse(&provider, &request)
    };
    let invalid = |error: ProviderSetupError| {
        assert!(matches!(error, ProviderSetupError::Invalid(_)), "{error}");
    };
    invalid(with(&|r| r.label = "caf\u{e9}".into()));
    invalid(with(&|r| r.listen = "8.8.8.8:8443".parse().unwrap()));
    invalid(with(&|r| r.listen = "0.0.0.0:8443".parse().unwrap()));
    for host in ["8.8.8.8", "::", "Laptop.lan", "a:b", "", "x/y", "fd00:0::1"] {
        invalid(with(&|r| r.host = Some(host.into())));
    }
}

#[test]
fn the_certificate_must_name_the_invited_host() {
    let provider = provider();
    for host in ["10.0.0.5", "laptop.lan"] {
        let mut request = provider.request();
        request.host = Some(host.into());
        let error = refuse(&provider, &request);
        assert_eq!(error.exit_code(), 6);
        assert!(error.to_string().contains(host), "{error}");
    }
}

#[test]
fn an_identity_that_is_incomplete_or_mixed_is_refused() {
    let provider = provider();
    let server_ca = provider.state.join(SERVER_CA);
    let saved = std::fs::read(&server_ca).unwrap();
    // Made before pairing existed.
    std::fs::remove_file(&server_ca).unwrap();
    let error = refuse(&provider, &provider.request());
    assert_eq!(error.exit_code(), 6);
    assert!(error.to_string().contains(SERVER_CA));
    // Another CA than the leaf's.
    std::fs::copy(provider.state.join("companion-ca.pem"), &server_ca).unwrap();
    let error = refuse(&provider, &provider.request());
    assert!(error.to_string().contains("was not signed by"), "{error}");
    std::fs::write(&server_ca, saved).unwrap();

    std::fs::remove_file(provider.state.join(PROVIDER_CERT)).unwrap();
    assert_eq!(refuse(&provider, &provider.request()).exit_code(), 6);
    std::fs::remove_file(provider.state.join("companion-ca.key")).unwrap();
    assert_eq!(
        refuse(&provider, &provider.request()),
        ProviderSetupError::CompanionCaMissing
    );
}
