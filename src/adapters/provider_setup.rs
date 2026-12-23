//! What the provider's offline setup modes share (docs/design/macos-setup-helper.md
//! §7.1): `--setup-provider-tls` (`provider_tls`) and `--companion-issue-and-enroll`
//! (`companion_issue`), and `--companion-pair` (`companion_pair`). The setup helper runs them as the provider account, so every
//! key is created by the provider, in its own state directory, never in the
//! operator's home. Each holds the stopped-provider lock for its whole run, works
//! in a private scratch directory inside the state root that it always removes, and
//! ends with an exit code the helper maps to its refusal class.
use crate::adapters::companion_identity::{StoppedProvider, private_directory, stopped_provider};
use crate::adapters::setup_tools::SetupError;
use std::path::{Path, PathBuf};

/// The provider's TLS files in its state root (the LaunchDaemon's arguments).
pub const PROVIDER_CERT: &str = "provider-cert.pem";
pub const PROVIDER_KEY: &str = "provider-key.pem";
pub const COMPANION_CA: &str = "companion-ca.pem";
/// The companion CA's key stays in state (design Q5 (a)), provider-owned 0600.
pub const COMPANION_CA_KEY: &str = "companion-ca.key";
/// The CA that signed the provider's leaf. Its key is discarded; the certificate
/// stays so that `--companion-pair` can give it to a joining companion.
pub const SERVER_CA: &str = "server-ca.pem";
/// The provider host's `openssl` (LibreSSL on macOS). The modes take no path.
pub const SYSTEM_OPENSSL: &str = "/usr/bin/openssl";

/// A refusal, with the exit code the helper reads (it never parses messages).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProviderSetupError {
    /// The request itself is refused (exit 2, as a usage error).
    #[error("{0}")]
    Invalid(String),
    /// A target exists and the request does not replace it (exit 3).
    #[error("{0} already exists; refusing to replace it")]
    Exists(String),
    /// The provider holds its state lock: it is running (exit 4).
    #[error("the provider is running; stop it first")]
    Running,
    /// The companion CA or its key is not in state (exit 5).
    #[error("the companion CA or its key is not in the provider state (tls.create first)")]
    CompanionCaMissing,
    /// The provider's TLS identity cannot be paired with (exit 6).
    #[error("{0}")]
    ServerIdentity(String),
    /// Anything else (exit 1).
    #[error("{0}")]
    Failed(String),
}

impl ProviderSetupError {
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Failed(_) => 1,
            Self::Invalid(_) => 2,
            Self::Exists(_) => 3,
            Self::Running => 4,
            Self::CompanionCaMissing => 5,
            Self::ServerIdentity(_) => 6,
        }
    }
}

impl From<SetupError> for ProviderSetupError {
    fn from(error: SetupError) -> Self {
        match error {
            SetupError::Invalid(message) => Self::Invalid(message),
            other => Self::Failed(other.to_string()),
        }
    }
}

/// The state root, checked private, with its store initialized and the
/// stopped-provider lock held until drop.
pub(crate) struct StoppedState {
    pub(crate) root: PathBuf,
    pub(crate) lock: StoppedProvider,
}

pub(crate) fn stopped_state(root: &Path) -> Result<StoppedState, ProviderSetupError> {
    private_directory(root).map_err(|_error| {
        ProviderSetupError::Failed(format!(
            "{} is not a private directory of this account",
            root.display()
        ))
    })?;
    crate::access::provider_store::initialize_existing_root(root).map_err(|_error| {
        ProviderSetupError::Failed("cannot initialize the provider state".into())
    })?;
    // The directory and the lock file are valid now: a refusal here is the lock.
    let lock = stopped_provider(root).map_err(|_error| ProviderSetupError::Running)?;
    Ok(StoppedState {
        root: root.to_path_buf(),
        lock,
    })
}

/// A private (0700) scratch directory in the state root, removed with its contents on drop.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(state: &StoppedState, purpose: &str) -> Result<Self, ProviderSetupError> {
        use std::os::unix::fs::DirBuilderExt;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|_error| ProviderSetupError::Failed("random source unavailable".into()))?;
        let name: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let path = state.root.join(format!(".{purpose}-{name}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_error| {
                ProviderSetupError::Failed("cannot create a scratch directory".into())
            })?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_dir_all(&self.0);
    }
}

/// Make `from` private (0600) and move it over `to` in the same directory tree.
pub(crate) fn install_private(from: &Path, to: &Path) -> Result<(), ProviderSetupError> {
    use std::os::unix::fs::PermissionsExt;
    let failed = || ProviderSetupError::Failed(format!("cannot install {}", to.display()));
    std::fs::set_permissions(from, std::fs::Permissions::from_mode(0o600))
        .map_err(|_error| failed())?;
    std::fs::File::open(from)
        .and_then(|file| file.sync_all())
        .map_err(|_error| failed())?;
    std::fs::rename(from, to).map_err(|_error| failed())
}

pub(crate) fn present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

pub(crate) fn sync_directory(path: &Path) {
    if let Ok(directory) = std::fs::File::open(path) {
        let _ignored = directory.sync_all();
    }
}

/// Lowercase hex SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
