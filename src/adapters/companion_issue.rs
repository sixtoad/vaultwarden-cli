//! `vaultwarden-accessd --companion-issue-and-enroll` (docs/design/macos-setup-helper.md
//! §7, §7.2, §7.3): the offline first-companion step. The companion's key never
//! leaves the companion: it sends a request (CSR, DER on stdin), the provider signs
//! a clientAuth leaf with the companion CA key in its state and enrolls that leaf
//! exactly as `--companion-enroll-cert` does, under one stopped-provider lock.
//! Enrollment never grants administration (`--companion-grant-admin` stays separate).
use crate::adapters::companion_identity::{STORE_FILE, enroll_stopped, enrolled};
use crate::adapters::csr::{csr_pem, parse_companion_csr};
use crate::adapters::provider_setup::{
    COMPANION_CA, COMPANION_CA_KEY, ProviderSetupError, Scratch, StoppedState, present, sha256_hex,
    stopped_state, sync_directory,
};
use crate::adapters::setup_tools::{random_serial, run_openssl, write_new_private};
use std::path::Path;

/// The issued leaf's validity. Client certificates are outside Apple's 825-day
/// server limit, but the same bound keeps re-enrollment in a predictable window.
pub const COMPANION_LEAF_DAYS: u32 = 825;
pub const MAX_LABEL_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCompanion {
    pub certificate_der: Vec<u8>,
    pub fingerprint_sha256: String,
}

impl IssuedCompanion {
    /// The JSON the helper reads on stdout.
    pub fn json(&self) -> serde_json::Value {
        use base64::{Engine, engine::general_purpose::STANDARD};
        serde_json::json!({
            "certificate_der": STANDARD.encode(&self.certificate_der),
            "fingerprint_sha256": self.fingerprint_sha256,
        })
    }
}

/// 1-64 printable ASCII characters, no leading or trailing space.
pub fn valid_companion_label(label: &str) -> bool {
    (1..=MAX_LABEL_CHARS).contains(&label.len())
        && label.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !label.starts_with(' ')
        && !label.ends_with(' ')
}

pub fn issue_and_enroll(
    state_root: &Path,
    openssl: &Path,
    csr_der: &[u8],
    label: &str,
) -> Result<IssuedCompanion, ProviderSetupError> {
    validate(csr_der, label)?;
    issue_and_enroll_in(&stopped_state(state_root)?, openssl, csr_der, label)
}

pub(crate) fn validate_label(label: &str) -> Result<(), ProviderSetupError> {
    if valid_companion_label(label) {
        Ok(())
    } else {
        Err(ProviderSetupError::Invalid(
            "the label must be 1-64 printable ASCII characters".into(),
        ))
    }
}

fn validate(csr_der: &[u8], label: &str) -> Result<(), ProviderSetupError> {
    validate_label(label)?;
    parse_companion_csr(csr_der)
        .map(drop)
        .map_err(|error| ProviderSetupError::Invalid(error.to_string()))
}

/// `issue_and_enroll` for a caller that already holds the stopped provider's
/// state (`--companion-pair`, which holds it for the whole pairing).
pub(crate) fn issue_and_enroll_in(
    state: &StoppedState,
    openssl: &Path,
    csr_der: &[u8],
    label: &str,
) -> Result<IssuedCompanion, ProviderSetupError> {
    validate(csr_der, label)?;
    let (ca, ca_key) = (
        state.root.join(COMPANION_CA),
        state.root.join(COMPANION_CA_KEY),
    );
    if !present(&ca) || !present(&ca_key) {
        return Err(ProviderSetupError::CompanionCaMissing);
    }
    let scratch = Scratch::new(state, "companion-issue")?;
    write_new_private(&scratch.join("companion.csr"), csr_pem(csr_der).as_bytes())?;
    write_new_private(
        &scratch.join("companion.ext"),
        b"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
          extendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n",
    )?;
    let (ca, ca_key) = (path_text(&ca)?, path_text(&ca_key)?);
    let (serial, days) = (random_serial()?, COMPANION_LEAF_DAYS.to_string());
    // The subject is the request's single printable common name (checked above);
    // no extension is copied from the request, which asks for none.
    run_openssl(
        openssl,
        scratch.path(),
        "signing the companion certificate",
        &[
            "x509",
            "-req",
            "-sha256",
            "-in",
            "companion.csr",
            "-CA",
            ca,
            "-CAkey",
            ca_key,
            "-set_serial",
            serial.as_str(),
            "-days",
            days.as_str(),
            "-extfile",
            "companion.ext",
            "-out",
            "companion.pem",
        ],
        None,
    )?;
    let leaf = scratch.join("companion.pem");
    {
        use std::os::unix::fs::PermissionsExt;
        // openssl honours the umask; enrollment reads only a private file.
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o600)).map_err(
            |_error| ProviderSetupError::Failed("cannot protect the issued certificate".into()),
        )?;
    }
    let certificate_der = {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let pem = std::fs::read(&leaf).map_err(|_error| {
            ProviderSetupError::Failed("cannot read the issued certificate".into())
        })?;
        CertificateDer::from_pem_slice(&pem)
            .map_err(|_error| ProviderSetupError::Failed("openssl wrote no certificate".into()))?
            .to_vec()
    };
    let issued = sha256_hex(&certificate_der);
    let fingerprint = match enroll_stopped(&state.root, &leaf, Path::new(ca), label, &state.lock) {
        Ok(fingerprint) => fingerprint,
        Err(_error) => enrolled_all_the_same(&state.root, &issued)?,
    };
    if fingerprint != issued {
        return Err(ProviderSetupError::Failed(
            "the enrolled fingerprint differs from the issued certificate".into(),
        ));
    }
    Ok(IssuedCompanion {
        certificate_der,
        fingerprint_sha256: fingerprint,
    })
}

/// Enrolling can fail after the new registry took the old one's place (its
/// directory could not be flushed), so the registry itself says what holds.
fn enrolled_all_the_same(root: &Path, issued: &str) -> Result<String, ProviderSetupError> {
    let failed = |message: String| Err(ProviderSetupError::Failed(message));
    let registry = root.join(STORE_FILE);
    if !present(&registry) {
        return failed("the provider refused to enroll the issued certificate".into());
    }
    match enrolled(&registry) {
        Ok(companions) if companions.iter().any(|one| one.fingerprint == issued) => {
            sync_directory(root);
            Ok(issued.to_owned())
        }
        Ok(_) => failed("the provider refused to enroll the issued certificate".into()),
        Err(_error) => failed(format!(
            "enrolling failed and the companion registry cannot be read: when it can, \
             revoke {issued} if --companion-list shows it"
        )),
    }
}

fn path_text(path: &Path) -> Result<&str, ProviderSetupError> {
    path.to_str()
        .ok_or_else(|| ProviderSetupError::Failed("the state root is not UTF-8".into()))
}

#[cfg(test)]
#[path = "companion_issue_tests.rs"]
mod tests;
