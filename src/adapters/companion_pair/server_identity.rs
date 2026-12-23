//! The provider's existing TLS identity, checked before anything is offered:
//! what the companion will verify after the pairing must hold already.
use crate::access::enrollment::hex;
use crate::adapters::companion_identity::private_file;
use crate::adapters::provider_setup::{
    COMPANION_CA, COMPANION_CA_KEY, PROVIDER_CERT, PROVIDER_KEY, ProviderSetupError, SERVER_CA,
    present,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, Error};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

pub(super) struct ServerIdentity {
    pub(super) tls: Arc<rustls::ServerConfig>,
    pub(super) pin: [u8; 32],
    pub(super) server_ca: Vec<u8>,
    pub(super) client_ca: Vec<u8>,
}

fn refused(message: impl Into<String>) -> ProviderSetupError {
    ProviderSetupError::ServerIdentity(message.into())
}

impl ServerIdentity {
    pub(super) fn load(root: &Path, host: &str) -> Result<Self, ProviderSetupError> {
        crate::install_rustls_crypto_provider();
        if !present(&root.join(COMPANION_CA)) || !present(&root.join(COMPANION_CA_KEY)) {
            return Err(ProviderSetupError::CompanionCaMissing);
        }
        for name in [PROVIDER_CERT, PROVIDER_KEY] {
            if !present(&root.join(name)) {
                return Err(refused(format!(
                    "{name} is not in the provider state (--setup-provider-tls first)"
                )));
            }
        }
        if !present(&root.join(SERVER_CA)) {
            return Err(refused(format!(
                "{SERVER_CA} is not in the provider state: this identity is older than \
                 pairing; put its server CA certificate there (PEM, mode 0600), or re-issue \
                 the identity with --setup-provider-tls --tls-replace"
            )));
        }
        let read = |name: &str| {
            private_file(&root.join(name))
                .map_err(|_error| refused(format!("{name} is not a private file")))
        };
        let unusable = |name: &str| refused(format!("{name} is not usable"));
        let certificate = |name: &str| {
            CertificateDer::from_pem_slice(&read(name)?).map_err(|_error| unusable(name))
        };
        let chain = CertificateDer::pem_slice_iter(&read(PROVIDER_CERT)?)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_error| unusable(PROVIDER_CERT))?;
        let (server_ca, client_ca) = (certificate(SERVER_CA)?, certificate(COMPANION_CA)?);
        let leaf = chain.first().ok_or_else(|| unusable(PROVIDER_CERT))?;
        verify(leaf, &server_ca, host)?;
        matching_key(&client_ca, &read(COMPANION_CA_KEY)?)?;
        let pin = Sha256::digest(leaf).into();
        let key = PrivateKeyDer::from_pem_slice(&read(PROVIDER_KEY)?)
            .map_err(|_error| unusable(PROVIDER_KEY))?;
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|_error| unusable(PROVIDER_KEY))?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.send_tls13_tickets = 0;
        Ok(Self {
            tls: Arc::new(tls),
            pin,
            server_ca: server_ca.to_vec(),
            client_ca: client_ca.to_vec(),
        })
    }

    pub(super) fn pin_hex(&self) -> String {
        hex(&self.pin)
    }
}

/// The companion CA's key signs what its certificate vouches for.
fn matching_key(ca: &CertificateDer<'_>, key: &[u8]) -> Result<(), ProviderSetupError> {
    let failed = |message: String| Err(ProviderSetupError::Failed(message));
    let Ok(key) = PrivateKeyDer::from_pem_slice(key) else {
        return failed(format!("{COMPANION_CA_KEY} is not usable"));
    };
    let crypto = rustls::crypto::ring::default_provider();
    match CertifiedKey::from_der(vec![ca.clone().into_owned()], key, &crypto) {
        Ok(_) => Ok(()),
        Err(Error::InconsistentKeys(_)) => failed(format!(
            "{COMPANION_CA_KEY} is not the key of {COMPANION_CA}: restore the pair that \
             belongs together"
        )),
        Err(_) => failed(format!(
            "{COMPANION_CA} and {COMPANION_CA_KEY} are not usable"
        )),
    }
}

/// The leaf is valid now, for `host`, and signed by `server_ca` itself: the
/// joiner gets no intermediate certificate.
fn verify(
    leaf: &CertificateDer<'_>,
    server_ca: &CertificateDer<'_>,
    host: &str,
) -> Result<(), ProviderSetupError> {
    let unusable_ca = || refused(format!("{SERVER_CA} is not usable"));
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(server_ca.clone().into_owned())
        .map_err(|_error| unusable_ca())?;
    let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|_error| unusable_ca())?;
    let name = ServerName::try_from(host.to_owned())
        .map_err(|_error| refused("the companion host is not a name or address"))?;
    let result = verifier.verify_server_cert(leaf, &[], &name, &[], UnixTime::now());
    result.map(drop).map_err(|error| match error {
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => refused(format!(
            "the provider certificate does not name {host}: use an address or name it has \
             (--companion-listen, --companion-host), or re-issue it with \
             --setup-provider-tls --tls-replace"
        )),
        Error::InvalidCertificate(
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        ) => refused("the provider certificate is not valid today"),
        _ => refused(format!(
            "{PROVIDER_CERT} was not signed by {SERVER_CA}: put the CA certificate that \
             signed it there, or re-issue the identity with --setup-provider-tls --tls-replace"
        )),
    })
}
