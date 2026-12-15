//! `vaultwarden-accessd --setup-provider-tls` (docs/design/macos-setup-helper.md
//! §7, §7.1): the provider's server identity and its companion client CA, created
//! by the provider in its own state. The server CA's key is discarded; the
//! companion CA's key stays in state (Q5 (a)) so `--companion-issue-and-enroll`
//! can sign the first companion. `vw-access setup tls` stays the manual path.
use crate::adapters::provider_setup::{
    COMPANION_CA, COMPANION_CA_KEY, PROVIDER_CERT, PROVIDER_KEY, ProviderSetupError, Scratch,
    install_private, present, stopped_state, sync_directory,
};
use crate::adapters::setup_tools::{CA_CONFIG, pem_leaf_sha256, random_serial, run_openssl};
use std::net::IpAddr;
use std::path::PathBuf;

pub const MAX_DNS_NAMES: usize = 4;
/// Ten years, as `vw-access setup tls` gives its CAs.
const CA_DAYS: &str = "3650";

#[derive(Debug, Clone)]
pub struct ProviderTlsRequest {
    pub state_root: PathBuf,
    pub openssl: PathBuf,
    /// Loopback only: `127.0.0.1` and/or `::1`.
    pub server_ips: Vec<IpAddr>,
    /// At most four `.local`/`.localhost` names.
    pub server_dns: Vec<String>,
    /// Server leaf validity, 1-825 days.
    pub days: u32,
    /// Re-issue the server identity over existing files. The companion CA is
    /// kept when its certificate is present, so enrolled companions keep working.
    pub replace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderTlsSummary {
    /// The server CA the companion trusts.
    pub server_ca_der: Vec<u8>,
    /// The companion's exact leaf pin.
    pub server_leaf_sha256: String,
    /// False when `replace` kept an existing companion CA.
    pub companion_ca_created: bool,
}

impl ProviderTlsSummary {
    /// The JSON the helper reads on stdout.
    pub fn json(&self) -> serde_json::Value {
        use base64::{Engine, engine::general_purpose::STANDARD};
        serde_json::json!({
            "server_ca_der": STANDARD.encode(&self.server_ca_der),
            "server_leaf_sha256": self.server_leaf_sha256,
            "companion_ca": if self.companion_ca_created { "created" } else { "kept" },
        })
    }
}

/// `^[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})*$`, ending in `.local` or `.localhost`.
pub fn valid_local_dns_name(name: &str) -> bool {
    name.len() <= 253
        && (name.ends_with(".local") || name.ends_with(".localhost"))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn validate(request: &ProviderTlsRequest) -> Result<(), ProviderSetupError> {
    let invalid = |message: &str| Err(ProviderSetupError::Invalid(message.into()));
    let loopback: [IpAddr; 2] = [[127, 0, 0, 1].into(), std::net::Ipv6Addr::LOCALHOST.into()];
    if request.server_ips.is_empty()
        || request.server_ips.iter().any(|ip| !loopback.contains(ip))
        || (request.server_ips.len() == 2 && request.server_ips[0] == request.server_ips[1])
        || request.server_ips.len() > 2
    {
        return invalid("server IPs must be 127.0.0.1 and/or ::1, each at most once");
    }
    let mut names = request.server_dns.clone();
    names.sort();
    names.dedup();
    if request.server_dns.len() > MAX_DNS_NAMES
        || names.len() != request.server_dns.len()
        || !request
            .server_dns
            .iter()
            .all(|name| valid_local_dns_name(name))
    {
        return invalid(
            "server DNS names: at most 4 distinct lowercase .local or .localhost names",
        );
    }
    if !(1..=825).contains(&request.days) {
        return invalid("leaf validity must be 1-825 days (Apple TLS policy)");
    }
    if !request.openssl.is_absolute() {
        return invalid("the openssl path must be absolute");
    }
    Ok(())
}

pub fn provider_tls(
    request: &ProviderTlsRequest,
) -> Result<ProviderTlsSummary, ProviderSetupError> {
    validate(request)?;
    let state = stopped_state(&request.state_root)?;
    let root = &state.root;
    let in_state = |name: &str| root.join(name);
    if !request.replace {
        for name in [PROVIDER_CERT, PROVIDER_KEY, COMPANION_CA, COMPANION_CA_KEY] {
            if present(&in_state(name)) {
                return Err(ProviderSetupError::Exists(name.into()));
            }
        }
    }
    // Enrolled companions chain to the companion CA certificate: keep it. Its key
    // may be absent (a manual install keeps it offline); only enrollment needs it.
    let create_companion_ca = !present(&in_state(COMPANION_CA));
    let scratch = Scratch::new(&state, "tls-setup")?;
    let openssl =
        |step: &str, args: &[&str]| run_openssl(&request.openssl, scratch.path(), step, args, None);
    let mut authorities = vec![("server-ca", "vaultwarden-accessd provider server CA")];
    if create_companion_ca {
        authorities.push(("companion-ca", "vaultwarden-accessd companion client CA"));
    }
    for (ca, cn) in authorities {
        write_scratch(
            &scratch,
            &format!("{ca}.cnf"),
            &CA_CONFIG.replace("@CN@", cn),
        )?;
        let (config, key, cert) = (
            format!("{ca}.cnf"),
            format!("{ca}.key"),
            format!("{ca}.pem"),
        );
        openssl(
            &format!("creating {ca}"),
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:3072",
                "-nodes",
                "-sha256",
                "-days",
                CA_DAYS,
                "-config",
                config.as_str(),
                "-keyout",
                key.as_str(),
                "-out",
                cert.as_str(),
            ],
        )?;
    }
    let mut san: Vec<String> = request
        .server_ips
        .iter()
        .map(|ip| format!("IP:{ip}"))
        .collect();
    san.extend(request.server_dns.iter().map(|dns| format!("DNS:{dns}")));
    write_scratch(
        &scratch,
        "provider.ext",
        &format!(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n\
             subjectAltName={}\n",
            san.join(",")
        ),
    )?;
    openssl(
        "creating the provider key",
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-sha256",
            "-subj",
            "/CN=vaultwarden-accessd provider",
            "-keyout",
            "provider-key.pem",
            "-out",
            "provider.csr",
        ],
    )?;
    let days = request.days.to_string();
    let serial = random_serial()?;
    openssl(
        "signing the provider certificate",
        &[
            "x509",
            "-req",
            "-sha256",
            "-in",
            "provider.csr",
            "-CA",
            "server-ca.pem",
            "-CAkey",
            "server-ca.key",
            "-set_serial",
            serial.as_str(),
            "-days",
            days.as_str(),
            "-extfile",
            "provider.ext",
            "-out",
            "provider-cert.pem",
        ],
    )?;
    openssl(
        "converting the server CA to DER",
        &[
            "x509",
            "-in",
            "server-ca.pem",
            "-outform",
            "DER",
            "-out",
            "server-ca.der",
        ],
    )?;
    let server_ca_der = std::fs::read(scratch.join("server-ca.der"))
        .map_err(|_error| ProviderSetupError::Failed("cannot read the server CA".into()))?;
    let server_leaf_sha256 = pem_leaf_sha256(&scratch.join("provider-cert.pem"))?;
    // Keys before the certificates that name them. The server CA key stays in
    // the scratch directory, which is removed: it is never in state.
    let mut moves = vec![(PROVIDER_KEY, PROVIDER_KEY), (PROVIDER_CERT, PROVIDER_CERT)];
    if create_companion_ca {
        moves.extend([
            ("companion-ca.key", COMPANION_CA_KEY),
            ("companion-ca.pem", COMPANION_CA),
        ]);
    }
    for (from, to) in moves {
        install_private(&scratch.join(from), &in_state(to))?;
    }
    sync_directory(root);
    Ok(ProviderTlsSummary {
        server_ca_der,
        server_leaf_sha256,
        companion_ca_created: create_companion_ca,
    })
}

fn write_scratch(scratch: &Scratch, name: &str, text: &str) -> Result<(), ProviderSetupError> {
    crate::adapters::setup_tools::write_new_private(&scratch.join(name), text.as_bytes())
        .map_err(ProviderSetupError::from)
}

#[cfg(test)]
#[path = "provider_tls_tests.rs"]
pub(crate) mod tests;
