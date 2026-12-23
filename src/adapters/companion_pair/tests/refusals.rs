//! What is refused before an invitation exists. The state stays as it was.
use super::*;

fn refuse(provider: &Provider, request: &PairRequest) -> ProviderSetupError {
    let before = provider.files();
    let (_keys, input) = channel();
    let signals = AtomicUsize::new(0);
    let result = pair(request, LIMITS, &input, &signals, &mut |_event| {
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
    assert!(error.to_string().contains("--tls-replace"), "{error}");
    std::fs::write(&server_ca, saved).unwrap();

    std::fs::remove_file(provider.state.join(PROVIDER_CERT)).unwrap();
    assert_eq!(refuse(&provider, &provider.request()).exit_code(), 6);
    std::fs::remove_file(provider.state.join("companion-ca.key")).unwrap();
    assert_eq!(
        refuse(&provider, &provider.request()),
        ProviderSetupError::CompanionCaMissing
    );
}

#[test]
fn a_full_registry_is_refused_before_an_invitation_exists() {
    let provider = provider();
    let entries = |from: usize, to: usize| -> Vec<Value> {
        (from..to)
            .map(|n| json!({"fingerprint": format!("{n:064x}"), "label": "x"}))
            .collect()
    };
    // Revoked companions keep their places.
    let write = |enrolled, revoked| {
        use std::os::unix::fs::PermissionsExt;
        let registry = json!({
            "version": 2, "identities": entries(0, enrolled),
            "revoked": entries(enrolled, enrolled + revoked),
        });
        let path = provider.state.join(STORE_FILE);
        std::fs::write(&path, registry.to_string()).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
    };
    write(1, 63);
    let error = refuse(&provider, &provider.request());
    assert!(error.to_string().contains("full"), "{error}");
    write(1, 62);
    let running = start(&provider, provider.request(), LIMITS);
    running.signal();
    running.not_paired(EndReason::Cancelled);
}

#[test]
fn a_companion_ca_key_of_another_ca_is_refused() {
    let provider = provider();
    let other = super::provider();
    let key = "companion-ca.key";
    std::fs::copy(other.state.join(key), provider.state.join(key)).unwrap();
    let error = refuse(&provider, &provider.request());
    assert!(error.to_string().contains("is not the key of"), "{error}");
}

/// The joiner checks the pinned leaf against the server CA alone.
#[test]
fn a_leaf_below_an_intermediate_ca_is_refused() {
    let provider = provider();
    let dir = &provider.state.join("../made");
    std::fs::create_dir(dir).unwrap();
    std::fs::write(dir.join("ca.ext"), "basicConstraints=critical,CA:TRUE\n").unwrap();
    std::fs::write(dir.join("leaf.ext"), "subjectAltName=IP:127.0.0.1\n").unwrap();
    let openssl = |arguments: &str| {
        let output = std::process::Command::new(&provider.openssl)
            .args(arguments.split(' '))
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(output.status.success(), "{arguments}: {output:?}");
    };
    for name in ["root", "middle", "leaf"] {
        openssl(&format!(
            "req -new -newkey rsa:2048 -nodes -subj /CN={name} -keyout {name}.key -out {name}.csr"
        ));
    }
    openssl(
        "x509 -req -sha256 -days 30 -in root.csr -signkey root.key -extfile ca.ext -out root.pem",
    );
    for (name, signer, extensions) in [("middle", "root", "ca.ext"), ("leaf", "middle", "leaf.ext")]
    {
        openssl(&format!(
            "x509 -req -sha256 -days 30 -in {name}.csr -CA {signer}.pem -CAkey {signer}.key \
             -set_serial 7 -extfile {extensions} -out {name}.pem"
        ));
    }
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let put = |name: &str, bytes: &[u8]| std::fs::write(provider.state.join(name), bytes).unwrap();
    put(
        PROVIDER_CERT,
        &[read("leaf.pem"), read("middle.pem")].concat(),
    );
    put("provider-key.pem", &read("leaf.key"));
    put(SERVER_CA, &read("root.pem"));
    let error = refuse(&provider, &provider.request());
    assert!(error.to_string().contains("was not signed by"), "{error}");
    // Signed by that CA itself, the same leaf is fine.
    put(SERVER_CA, &read("middle.pem"));
    let running = start(&provider, provider.request(), LIMITS);
    running.signal();
    running.not_paired(EndReason::Cancelled);
}
