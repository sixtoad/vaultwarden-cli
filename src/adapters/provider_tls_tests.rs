use super::*;
use crate::adapters::provider_setup::COMPANION_CA_KEY;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

pub(crate) fn openssl() -> Option<PathBuf> {
    [
        "/usr/bin/openssl",
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.exists())
}

/// A provider state root as the installer leaves it: an empty private directory,
/// below a canonical private parent (no /var symlink on macOS).
pub(crate) fn state_root() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir.path().canonicalize().unwrap().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    (dir, state)
}

pub(crate) fn request(state: &Path, openssl: PathBuf) -> ProviderTlsRequest {
    ProviderTlsRequest {
        state_root: state.to_path_buf(),
        openssl,
        scope: TlsScope::Loopback,
        server_ips: vec!["127.0.0.1".parse().unwrap()],
        server_dns: vec![],
        days: 397,
        replace: false,
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn read(state: &Path, name: &str) -> Vec<u8> {
    std::fs::read(state.join(name)).unwrap()
}

#[test]
fn creates_the_provider_identity_and_companion_ca_in_state_only() {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    crate::install_rustls_crypto_provider();
    let (_dir, state) = state_root();
    let summary = provider_tls(&request(&state, openssl)).unwrap();
    assert!(summary.companion_ca_created);
    // The five files, private, plus the store the provider's first start would make;
    // no scratch directory and no server CA key remain.
    assert_eq!(
        names(&state),
        [
            ".provider-state.lock",
            COMPANION_CA_KEY,
            COMPANION_CA,
            PROVIDER_CERT,
            PROVIDER_KEY,
            "provider-state.json",
            SERVER_CA,
        ]
    );
    for name in names(&state) {
        let meta = std::fs::symlink_metadata(state.join(&name)).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600, "{name}");
        assert_eq!(meta.nlink(), 1, "{name}");
    }
    let leaf = CertificateDer::from_pem_slice(&read(&state, PROVIDER_CERT)).unwrap();
    assert_eq!(
        summary.server_leaf_sha256,
        crate::adapters::provider_setup::sha256_hex(&leaf)
    );
    // The server CA certificate stays, for `--companion-pair` to hand over.
    assert_eq!(
        CertificateDer::from_pem_slice(&read(&state, SERVER_CA)).unwrap(),
        CertificateDer::from(summary.server_ca_der.clone())
    );
    // The provider serves this identity exactly as Companion::bind loads it.
    let key = PrivateKeyDer::from_pem_slice(&read(&state, PROVIDER_KEY)).unwrap();
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.clone()], key)
        .unwrap();
    // The companion trusts the returned server CA for 127.0.0.1 and nothing else.
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(summary.server_ca_der.clone()))
        .unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder(roots.into())
        .build()
        .unwrap();
    let now = UnixTime::now();
    let name = |n: &str| ServerName::try_from(n.to_owned()).unwrap();
    verifier
        .verify_server_cert(&leaf, &[], &name("127.0.0.1"), &[], now)
        .unwrap();
    assert!(
        verifier
            .verify_server_cert(&leaf, &[], &name("127.0.0.2"), &[], now)
            .is_err()
    );
    let json = summary.json();
    assert_eq!(json["companion_ca"], "created");
    assert_eq!(json["server_leaf_sha256"], summary.server_leaf_sha256);
}

#[test]
fn never_replaces_without_replace_and_replace_keeps_the_companion_ca() {
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    let (_dir, state) = state_root();
    let first = provider_tls(&request(&state, openssl.clone())).unwrap();
    let server_ca = read(&state, SERVER_CA);
    let before: Vec<_> = [PROVIDER_CERT, COMPANION_CA, COMPANION_CA_KEY]
        .map(|name| read(&state, name))
        .to_vec();
    assert_eq!(
        provider_tls(&request(&state, openssl.clone())),
        Err(ProviderSetupError::Exists(PROVIDER_CERT.into()))
    );
    assert_eq!(read(&state, PROVIDER_CERT), before[0]);
    let mut replace = request(&state, openssl.clone());
    replace.replace = true;
    replace.server_dns = vec!["mac.local".into()];
    let second = provider_tls(&replace).unwrap();
    assert!(!second.companion_ca_created);
    assert_ne!(second.server_leaf_sha256, first.server_leaf_sha256);
    assert_ne!(second.server_ca_der, first.server_ca_der);
    assert!(read(&state, SERVER_CA) != server_ca);
    assert_ne!(read(&state, PROVIDER_CERT), before[0]);
    assert_eq!(read(&state, COMPANION_CA), before[1]);
    assert_eq!(read(&state, COMPANION_CA_KEY), before[2]);
    // Without the companion CA certificate a replace creates a new pair.
    std::fs::remove_file(state.join(COMPANION_CA)).unwrap();
    let third = provider_tls(&replace).unwrap();
    assert!(third.companion_ca_created);
    assert_ne!(read(&state, COMPANION_CA_KEY), before[2]);
    // A companion CA alone also blocks a first creation.
    let (_other, fresh) = state_root();
    std::fs::write(fresh.join(COMPANION_CA_KEY), b"x").unwrap();
    assert_eq!(
        provider_tls(&request(&fresh, openssl)),
        Err(ProviderSetupError::Exists(COMPANION_CA_KEY.into()))
    );
}

#[test]
fn refuses_other_names_ips_and_validity_before_touching_state() {
    let (_dir, state) = state_root();
    let base = request(&state, PathBuf::from("/nonexistent/openssl"));
    let mut cases: Vec<ProviderTlsRequest> = Vec::new();
    for ips in [
        vec![],
        vec!["127.0.0.2"],
        vec!["10.0.0.1"],
        vec!["127.0.0.1", "127.0.0.1"],
        vec!["::2"],
    ] {
        cases.push(ProviderTlsRequest {
            server_ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            ..base.clone()
        });
    }
    for dns in [
        vec!["example.com"],
        vec!["Mac.local"],
        vec!["mac..local"],
        vec!["mac_1.local"],
        vec!["a.local", "a.local"],
        vec!["a.local", "b.local", "c.local", "d.local", "e.local"],
    ] {
        cases.push(ProviderTlsRequest {
            server_dns: dns.into_iter().map(str::to_owned).collect(),
            ..base.clone()
        });
    }
    for days in [0, 826] {
        cases.push(ProviderTlsRequest {
            days,
            ..base.clone()
        });
    }
    cases.push(ProviderTlsRequest {
        openssl: PathBuf::from("openssl"),
        ..base.clone()
    });
    for case in cases {
        assert!(
            matches!(provider_tls(&case), Err(ProviderSetupError::Invalid(_))),
            "{case:?}"
        );
    }
    assert!(
        names(&state).is_empty(),
        "nothing is created for a refused request"
    );
    assert!(valid_local_dns_name("vault.localhost"));
    assert!(valid_local_dns_name("my-mac.local"));
    assert!(!valid_local_dns_name("local"));
}

#[test]
fn refuses_a_running_provider_and_a_shared_state_root() {
    let (_dir, state) = state_root();
    crate::access::provider_store::initialize_existing_root(&state).unwrap();
    let held = crate::adapters::companion_identity::stopped_provider(&state).unwrap();
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    assert_eq!(
        provider_tls(&request(&state, openssl.clone())),
        Err(ProviderSetupError::Running)
    );
    drop(held);
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        provider_tls(&request(&state, openssl)),
        Err(ProviderSetupError::Failed(_))
    ));
    assert_eq!(ProviderSetupError::Running.exit_code(), 4);
    assert_eq!(ProviderSetupError::Exists(String::new()).exit_code(), 3);
    assert_eq!(ProviderSetupError::Invalid(String::new()).exit_code(), 2);
    assert_eq!(ProviderSetupError::CompanionCaMissing.exit_code(), 5);
}

fn scoped(scope: TlsScope, ips: &[&str], dns: &[&str]) -> ProviderTlsRequest {
    ProviderTlsRequest {
        scope,
        server_ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        server_dns: dns.iter().map(|name| (*name).to_owned()).collect(),
        ..request(
            Path::new("/nonexistent/state"),
            PathBuf::from("/usr/bin/openssl"),
        )
    }
}

const PRIVATE_IPS: [&str; 12] = [
    "10.0.0.1",
    "10.255.255.254",
    "172.16.0.1",
    "172.31.255.254",
    "192.168.1.20",
    "100.64.0.1",
    "100.127.255.254",
    "fc00::1",
    "fd12:3456:789a::1",
    "fdff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
    "127.0.0.1",
    "::1",
];
const PUBLIC_OR_SPECIAL_IPS: [&str; 16] = [
    "8.8.8.8",
    "1.1.1.1",
    "172.15.255.254",
    "172.32.0.1",
    "192.169.0.1",
    "100.63.255.254",
    "100.128.0.1",
    "169.254.10.1",
    "0.0.0.0",
    "255.255.255.255",
    "224.0.0.1",
    "127.0.0.2",
    "fe80::1",
    "2001:db8::1",
    "::ffff:10.0.0.1",
    "::",
];

/// Design §9.4, owner decision Q8 (a): the default scope is today's, the
/// companion scope adds private addresses and owner-typed names only.
#[test]
fn the_default_scope_is_unchanged_and_refuses_private_addresses() {
    assert_eq!(TlsScope::default(), TlsScope::Loopback);
    for ip in ["127.0.0.1", "::1"] {
        assert_eq!(validate(&scoped(TlsScope::Loopback, &[ip], &[])), Ok(()));
    }
    assert_eq!(
        validate(&scoped(
            TlsScope::Loopback,
            &["127.0.0.1", "::1"],
            &["mac.local"]
        )),
        Ok(())
    );
    for ip in PRIVATE_IPS.iter().chain(&PUBLIC_OR_SPECIAL_IPS) {
        if ["127.0.0.1", "::1"].contains(ip) {
            continue;
        }
        assert!(
            matches!(
                validate(&scoped(TlsScope::Loopback, &[ip], &[])),
                Err(ProviderSetupError::Invalid(_))
            ),
            "{ip}"
        );
    }
    for name in ["laptop.lan", "vault.home.arpa", "laptop"] {
        assert!(
            validate(&scoped(TlsScope::Loopback, &["127.0.0.1"], &[name])).is_err(),
            "{name}"
        );
    }
    // A DNS name alone is still not enough for the loopback scope.
    assert!(validate(&scoped(TlsScope::Loopback, &[], &["mac.local"])).is_err());
}

#[test]
fn the_companion_scope_adds_private_addresses_and_valid_names_only() {
    for ip in PRIVATE_IPS {
        assert_eq!(
            validate(&scoped(TlsScope::Companion, &[ip], &[])),
            Ok(()),
            "{ip}"
        );
        assert!(private_companion_ip(&ip.parse().unwrap()), "{ip}");
    }
    for ip in PUBLIC_OR_SPECIAL_IPS {
        assert!(
            matches!(
                validate(&scoped(TlsScope::Companion, &[ip], &[])),
                Err(ProviderSetupError::Invalid(_))
            ),
            "{ip}"
        );
        assert!(!private_companion_ip(&ip.parse().unwrap()), "{ip}");
    }
    for name in [
        "laptop.lan",
        "vault.home.arpa",
        "pop-os.tail1234.ts.net",
        "mac.local",
        "a1.example",
        "x.y.z",
    ] {
        assert_eq!(
            validate(&scoped(TlsScope::Companion, &[], &[name])),
            Ok(()),
            "{name}"
        );
        assert!(valid_dns_name(name), "{name}");
    }
    let long_label = "a".repeat(64);
    let long_name = format!("{}.lan", ["abcdefghi"; 26].join("."));
    for name in [
        "",
        "laptop",
        "lan",
        "com",
        "local",
        "Laptop.lan",
        "-laptop.lan",
        "laptop-.lan",
        "*.lan",
        "a..lan",
        ".lan",
        "lan.",
        "laptop.lan.",
        "10.0.0.1",
        "host.123",
        "a_b.lan",
        "café.lan",
        "a b.lan",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        assert!(
            validate(&scoped(TlsScope::Companion, &["10.0.0.1"], &[name])).is_err(),
            "{name:?}"
        );
        assert!(!valid_dns_name(name), "{name:?}");
    }
    // Counts and duplicates.
    assert!(validate(&scoped(TlsScope::Companion, &[], &[])).is_err());
    assert_eq!(
        validate(&scoped(
            TlsScope::Companion,
            &["10.0.0.1", "192.168.1.2", "100.64.0.1", "fd00::1"],
            &["a.lan", "b.lan", "c.lan", "d.lan"]
        )),
        Ok(())
    );
    assert!(
        validate(&scoped(
            TlsScope::Companion,
            &["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"],
            &[]
        ))
        .is_err()
    );
    assert!(validate(&scoped(TlsScope::Companion, &["10.0.0.1", "10.0.0.1"], &[])).is_err());
    assert!(
        validate(&scoped(
            TlsScope::Companion,
            &["10.0.0.1"],
            &["a.lan", "a.lan"]
        ))
        .is_err()
    );
    assert!(
        validate(&scoped(
            TlsScope::Companion,
            &["10.0.0.1"],
            &["a.lan", "b.lan", "c.lan", "d.lan", "e.lan"]
        ))
        .is_err()
    );
    // One public address refuses the whole request.
    assert!(validate(&scoped(TlsScope::Companion, &["10.0.0.1", "8.8.8.8"], &[])).is_err());
}

#[test]
fn a_companion_scope_identity_verifies_for_its_private_names_only() {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    crate::install_rustls_crypto_provider();
    let (_dir, state) = state_root();
    let summary = provider_tls(&ProviderTlsRequest {
        scope: TlsScope::Companion,
        server_ips: vec![
            "192.168.1.20".parse().unwrap(),
            "fd7a:115c:a1e0::1".parse().unwrap(),
        ],
        server_dns: vec!["pop-os.lan".into()],
        ..request(&state, openssl)
    })
    .unwrap();
    let leaf = CertificateDer::from_pem_slice(&read(&state, PROVIDER_CERT)).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(summary.server_ca_der.clone()))
        .unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder(roots.into())
        .build()
        .unwrap();
    let now = UnixTime::now();
    let name = |n: &str| ServerName::try_from(n.to_owned()).unwrap();
    for host in ["192.168.1.20", "fd7a:115c:a1e0::1", "pop-os.lan"] {
        verifier
            .verify_server_cert(&leaf, &[], &name(host), &[], now)
            .unwrap();
    }
    for host in ["127.0.0.1", "192.168.1.21", "other.lan"] {
        assert!(
            verifier
                .verify_server_cert(&leaf, &[], &name(host), &[], now)
                .is_err(),
            "{host}"
        );
    }
}

/// Design §8.3: the server CA `--setup-provider-tls` returns is name-constrained
/// to the leaf's SANs (its key is discarded, so the constraint is read from DER).
#[test]
fn the_returned_server_ca_is_name_constrained() {
    let Some(openssl) = openssl() else {
        eprintln!("skipping: no openssl executable");
        return;
    };
    let (dir, state) = state_root();
    let summary = provider_tls(&request(&state, openssl.clone())).unwrap();
    let der = dir.path().join("server-ca.der");
    std::fs::write(&der, &summary.server_ca_der).unwrap();
    let output = std::process::Command::new(&openssl)
        .args(["x509", "-inform", "DER", "-noout", "-text", "-in"])
        .arg(&der)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Name Constraints: critical"), "{text}");
    assert!(text.contains("IP:127.0.0.1/255.255.255.255"), "{text}");
    assert!(text.contains("DNS:invalid"), "{text}");
    let companion = std::process::Command::new(&openssl)
        .args(["x509", "-noout", "-text", "-in"])
        .arg(state.join(COMPANION_CA))
        .output()
        .unwrap();
    assert!(
        !String::from_utf8(companion.stdout)
            .unwrap()
            .contains("Name Constraints")
    );
}
