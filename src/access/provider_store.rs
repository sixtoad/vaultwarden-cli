//! Hardened, provider-owned state persistence.
//!
//! The lock file has a stable inode for its full lifetime. State is written to
//! a private new file, synced, atomically renamed, then the directory is
//! synced, so a failed replacement cannot advance in-memory authority.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    io::AsRawFd,
};
use std::path::{Path, PathBuf};

use super::agent_binding::{AgentAuditEvent, AgentBinding, validate_registry};
use super::policy::{ApprovedImage, OperationPolicy};
use super::provider::{ProviderDiagnostic, ProviderError};

const STATE_FILE: &str = "provider-state.json";
const LOCK_FILE: &str = ".provider-state.lock";
const TEMP_FILE: &str = ".provider-state.json.new";
const STATE_SCHEMA_VERSION: u8 = 2;
const PRIVATE_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
#[cfg(test)]
type WriteTestHook = std::cell::RefCell<Option<Box<dyn FnMut(u8) -> bool>>>;
#[cfg(test)]
type ReadTestHook = std::cell::RefCell<Option<Box<dyn FnMut() -> bool>>>;
#[cfg(test)]
thread_local! {
    pub(crate) static WRITE_TEST_HOOK: WriteTestHook = std::cell::RefCell::new(None);
    pub(crate) static READ_TEST_HOOK: ReadTestHook = std::cell::RefCell::new(None);
    pub(crate) static TEST_STATE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
fn write_test_failure(stage: u8) -> bool {
    WRITE_TEST_HOOK.with(|hook| {
        hook.borrow_mut()
            .as_mut()
            .is_some_and(|action| action(stage))
    })
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(try_from = "StoredProviderState")]
pub(crate) struct ProviderState {
    pub(crate) schema_version: u8,
    pub(crate) lifecycle_epoch: u64,
    pub(crate) pairings: Vec<AgentBinding>,
    pub(crate) agent_audit: Vec<AgentAuditEvent>,
    /// Consumed status-query nonces, outside immutable request/audit records.
    pub(crate) query_replay_markers: Vec<String>,
    #[serde(default)]
    pub(crate) approved_images: Vec<ApprovedImage>,
    pub(crate) operations: Vec<OperationPolicy>,
    pub(crate) requests: Vec<RequestRecord>,
}

// Only schema 1 with no pairings can acquire the new representation. Decode
// directly into a closed struct to retain duplicate-field rejection.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProviderState {
    schema_version: u8,
    lifecycle_epoch: u64,
    pairings: Vec<AgentBinding>,
    agent_audit: Option<Vec<AgentAuditEvent>>,
    #[serde(default)]
    query_replay_markers: Vec<String>,
    #[serde(default)]
    approved_images: Vec<ApprovedImage>,
    operations: Vec<OperationPolicy>,
    requests: Vec<RequestRecord>,
}

impl TryFrom<StoredProviderState> for ProviderState {
    type Error = ProviderError;

    fn try_from(raw: StoredProviderState) -> Result<Self, Self::Error> {
        let agent_audit = match raw.schema_version {
            1 if raw.pairings.is_empty() && raw.agent_audit.is_none() => Vec::new(),
            STATE_SCHEMA_VERSION => raw
                .agent_audit
                .ok_or_else(|| error(ProviderDiagnostic::InvalidState))?,
            _ => return Err(error(ProviderDiagnostic::InvalidState)),
        };
        Ok(Self {
            schema_version: STATE_SCHEMA_VERSION,
            lifecycle_epoch: raw.lifecycle_epoch,
            pairings: raw.pairings,
            agent_audit,
            query_replay_markers: raw.query_replay_markers,
            approved_images: raw.approved_images,
            operations: raw.operations,
            requests: raw.requests,
        })
    }
}

impl ProviderState {
    fn initial() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            lifecycle_epoch: 0,
            pairings: Vec::new(),
            agent_audit: Vec::new(),
            query_replay_markers: Vec::new(),
            approved_images: Vec::new(),
            operations: Vec::new(),
            requests: Vec::new(),
        }
    }
    pub(crate) fn validate(&self) -> Result<(), ProviderError> {
        #[cfg(target_os = "linux")]
        let owner = current_uid();
        #[cfg(target_os = "macos")]
        let owner = crate::adapters::native::identity::load()
            .map_err(|_error| error(ProviderDiagnostic::UnsafeState))?
            .operator_uid;
        self.validate_for_owner(owner)
    }
    fn validate_for_owner(&self, owner_uid: u32) -> Result<(), ProviderError> {
        if self.schema_version != STATE_SCHEMA_VERSION {
            return Err(error(ProviderDiagnostic::InvalidState));
        }
        validate_registry(&self.pairings, &self.agent_audit, owner_uid)?;
        let mut image_ids: Vec<&str> = self.approved_images.iter().map(ApprovedImage::id).collect();
        image_ids.sort_unstable();
        if image_ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(error(ProviderDiagnostic::InvalidState));
        }
        for image in &self.approved_images {
            image
                .validate_integrity()
                .map_err(|_error| error(ProviderDiagnostic::InvalidState))?;
        }
        let mut operation_ids: Vec<&str> =
            self.operations.iter().map(OperationPolicy::id).collect();
        operation_ids.sort_unstable();
        if operation_ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(error(ProviderDiagnostic::InvalidState));
        }
        for policy in &self.operations {
            policy
                .validate_integrity()
                .map_err(|_error| error(ProviderDiagnostic::InvalidState))?;
            let Some(image) = self
                .approved_images
                .iter()
                .find(|image| image.id() == policy.image_id())
            else {
                return Err(error(ProviderDiagnostic::InvalidState));
            };
            if !policy.image_matches(image) {
                return Err(error(ProviderDiagnostic::InvalidState));
            }
        }
        let mut ids = std::collections::HashSet::new();
        let mut replay_markers = std::collections::HashSet::new();
        for marker in &self.query_replay_markers {
            if !super::valid_sha256(marker) || !replay_markers.insert(marker) {
                return Err(error(ProviderDiagnostic::InvalidState));
            }
        }
        for request in &self.requests {
            if !ids.insert(&request.id) {
                return Err(error(ProviderDiagnostic::InvalidState));
            }
            if let Some(direct) = &request.direct {
                use super::direct_request::DirectStatus;
                if direct
                    .replay_digest
                    .as_ref()
                    .is_some_and(|digest| !replay_markers.insert(digest))
                {
                    return Err(error(ProviderDiagnostic::InvalidState));
                }
                let consistent = matches!(
                    (&request.status, &direct.review.status),
                    (RequestLifecycleStatus::Pending, DirectStatus::Pending)
                        | (RequestLifecycleStatus::Approved, DirectStatus::Approved)
                        | (RequestLifecycleStatus::Running, DirectStatus::Running)
                        | (RequestLifecycleStatus::Invalidated, DirectStatus::Expired)
                        | (RequestLifecycleStatus::Denied, DirectStatus::Denied)
                        | (
                            RequestLifecycleStatus::Completed,
                            DirectStatus::Completed { .. }
                        )
                        | (RequestLifecycleStatus::Failed, DirectStatus::Failed { .. })
                );
                if direct.agent_owner.as_ref().is_some_and(|owner| {
                    !self.pairings.iter().any(|binding| owner.matches(binding))
                }) {
                    return Err(error(ProviderDiagnostic::InvalidState));
                }
                if !consistent
                    || !direct.validate(&request.id, self.lifecycle_epoch)
                    || (request.status.is_unexecuted()
                        && !direct.execution_claimed
                        && request.status != RequestLifecycleStatus::Running
                        && direct.lifecycle_epoch != self.lifecycle_epoch)
                {
                    return Err(error(ProviderDiagnostic::InvalidState));
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestRecord {
    pub(crate) id: String,
    pub(crate) status: RequestLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) direct: Option<super::direct_request::DirectRecord>,
}
impl RequestRecord {
    /// The sole mutation path for direct lifecycle and its redacted audit.
    pub(crate) fn transition(
        &mut self,
        next: super::direct_request::DirectStatus,
        outcome: super::direct_request::DecisionOutcome,
        now: u64,
    ) -> Result<(), ProviderError> {
        use super::direct_request::DirectStatus as S;
        let direct = self
            .direct
            .as_mut()
            .ok_or_else(|| error(ProviderDiagnostic::InvalidState))?;
        let legal = matches!(
            (&direct.review.status, &next),
            (S::Pending, S::Approved | S::Denied | S::Expired)
                | (S::Approved, S::Expired | S::Running)
                | (S::Running, S::Completed { .. } | S::Failed { .. })
        ) || (direct.execution_claimed
            && direct.review.status == S::Approved
            && matches!(next, S::Failed { .. }));
        if !legal {
            return Err(error(ProviderDiagnostic::InvalidState));
        }
        self.status = match next {
            S::Pending => return Err(error(ProviderDiagnostic::InvalidState)),
            S::Approved => RequestLifecycleStatus::Approved,
            S::Denied => RequestLifecycleStatus::Denied,
            S::Expired => RequestLifecycleStatus::Invalidated,
            S::Running => RequestLifecycleStatus::Running,
            S::Completed { .. } => RequestLifecycleStatus::Completed,
            S::Failed { .. } => RequestLifecycleStatus::Failed,
        };
        if next == S::Approved {
            direct.approval = Some(direct.approval_binding());
        }
        if next.is_terminal() {
            direct.approval = None;
        }
        direct.audit.push(super::history::HistoryEvent::snapshot(
            direct,
            direct.audit.len() as u32,
            now,
            super::history::outcome(&next, outcome),
            Some(next.clone()),
        ));
        direct.review.status = next;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequestLifecycleStatus {
    Pending,
    Approved,
    Running,
    Invalidated,
    Denied,
    Completed,
    Failed,
}
impl RequestLifecycleStatus {
    pub(crate) fn is_unexecuted(self) -> bool {
        matches!(self, Self::Pending | Self::Approved | Self::Running)
    }
}

#[derive(Debug)]
pub(crate) struct ProviderStore {
    root: PathBuf,
    owner_uid: u32,
    #[cfg(target_os = "macos")]
    administrator_uid: u32,
    poisoned: bool,
    _writer_lock: WriterLock,
}
/// The provider's exclusive `flock`, released explicitly before its descriptor
/// closes.
///
/// An `flock` belongs to the open file description and lasts while any process
/// still references it. A child that another thread spawns (`fork`, or
/// `posix_spawn` even with `POSIX_SPAWN_CLOEXEC_DEFAULT`) shares every
/// description of this process until its exec closes the close-on-exec ones, so
/// merely closing ours left the lock held for that window: a provider restarted
/// in the same process met `EWOULDBLOCK` and failed with `PersistenceFailure`.
/// `LOCK_UN` releases the description's lock whatever else still references it.
#[derive(Debug)]
struct WriterLock(File);
impl Drop for WriterLock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl ProviderStore {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn open(root: impl Into<PathBuf>) -> Result<Self, ProviderError> {
        Self::open_with_cleanup(root, || Ok(()))
    }
    pub(crate) fn open_with_cleanup(
        root: impl Into<PathBuf>,
        cleanup: impl FnOnce() -> Result<(), ()>,
    ) -> Result<Self, ProviderError> {
        Self::open_for_owner_with_cleanup(root.into(), current_uid(), cleanup)
    }
    fn open_for_owner_with_cleanup(
        root: PathBuf,
        owner_uid: u32,
        cleanup: impl FnOnce() -> Result<(), ()>,
    ) -> Result<Self, ProviderError> {
        if !root.exists() {
            create_initial_layout(&root, owner_uid)?;
        }
        validate_dir(&root, owner_uid, true)?;
        validate_regular_file(&root.join(LOCK_FILE), PRIVATE_FILE_MODE, owner_uid)?;
        let lock = open_existing(&root.join(LOCK_FILE), true)?;
        validate_open_file(&lock, PRIVATE_FILE_MODE, owner_uid)?;
        try_lock_exclusive(&lock)?;
        let lock = WriterLock(lock);
        #[cfg(target_os = "macos")]
        let identity = crate::adapters::native::identity::load()
            .map_err(|_error| error(ProviderDiagnostic::UnsafeState))?;
        #[cfg(target_os = "macos")]
        if identity.provider_uid != owner_uid {
            return Err(error(ProviderDiagnostic::UnsafeState));
        }
        let store = Self {
            #[cfg(target_os = "macos")]
            administrator_uid: identity.operator_uid,
            root,
            owner_uid,
            poisoned: false,
            _writer_lock: lock,
        };
        // The stable writer is held. Revoke crashed-process authority before any
        // state decoding, permission/integrity checks or lifecycle persistence.
        cleanup().map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
        store.read_state().map(|_| store)
    }
    pub(crate) fn owner_uid(&self) -> u32 {
        #[cfg(target_os = "linux")]
        {
            self.owner_uid
        }
        #[cfg(target_os = "macos")]
        {
            self.administrator_uid
        }
    }
    pub(crate) fn read_state(&self) -> Result<ProviderState, ProviderError> {
        #[cfg(test)]
        TEST_STATE_READS.with(|count| count.set(count.get() + 1));
        self.ensure_healthy()?;
        validate_layout(&self.root, self.owner_uid)?;
        let mut file = open_existing(&self.state_path(), false)?;
        validate_open_file(&file, PRIVATE_FILE_MODE, self.owner_uid)?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|_error| error(ProviderDiagnostic::InvalidState))?;
        #[cfg(test)]
        if READ_TEST_HOOK.with(|hook| hook.borrow_mut().as_mut().is_some_and(|action| action())) {
            return Err(error(ProviderDiagnostic::InvalidState));
        }
        let state: ProviderState =
            serde_json::from_str(&raw).map_err(|_error| error(ProviderDiagnostic::InvalidState))?;
        state.validate_for_owner(self.owner_uid())?;
        Ok(state)
    }
    pub(crate) fn write_state(&mut self, state: &ProviderState) -> Result<(), ProviderError> {
        self.write_state_guarded(state, || true)
    }
    pub(crate) fn write_state_guarded(
        &mut self,
        state: &ProviderState,
        still_authorized: impl Fn() -> bool,
    ) -> Result<(), ProviderError> {
        self.ensure_healthy()?;
        state.validate_for_owner(self.owner_uid())?;
        validate_layout(&self.root, self.owner_uid)?;
        let encoded = serde_json::to_vec(state)
            .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
        let temporary = self.temp_path();
        remove_stale_private_temp(&temporary, self.owner_uid)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
        if file
            .set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
            .and_then(|()| file.write_all(&encoded))
            .and_then(|()| file.sync_all())
            .is_err()
        {
            let _ignored = fs::remove_file(&temporary);
            return Err(error(ProviderDiagnostic::PersistenceFailure));
        }
        if let Err(err) = validate_open_file(&file, PRIVATE_FILE_MODE, self.owner_uid) {
            let _ignored = fs::remove_file(&temporary);
            return Err(err);
        }
        #[cfg(test)]
        if write_test_failure(0) {
            return Err(error(ProviderDiagnostic::PersistenceFailure));
        }
        if !still_authorized() {
            fs::remove_file(&temporary)
                .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
            return Err(error(ProviderDiagnostic::ExpiredAccessRequest));
        }
        fs::rename(&temporary, self.state_path())
            .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
        #[cfg(test)]
        if write_test_failure(1) {
            self.poisoned = true;
            return Err(error(ProviderDiagnostic::PersistenceFailure));
        }
        if sync_directory(&self.root).is_err() || !still_authorized() {
            self.poisoned = true;
            return Err(error(ProviderDiagnostic::PersistenceFailure));
        }
        Ok(())
    }
    pub(crate) fn invalidate_unexecuted(&mut self) -> Result<ProviderState, ProviderError> {
        self.invalidate(false)
    }
    pub(crate) fn invalidate_recovered(&mut self) -> Result<ProviderState, ProviderError> {
        self.invalidate(true)
    }
    fn invalidate(&mut self, recovered: bool) -> Result<ProviderState, ProviderError> {
        let mut state = self.read_state()?;
        state.lifecycle_epoch = state
            .lifecycle_epoch
            .checked_add(1)
            .ok_or_else(|| error(ProviderDiagnostic::PersistenceFailure))?;
        for request in &mut state.requests {
            if request.status.is_unexecuted() {
                if !recovered
                    && request.direct.as_ref().is_some_and(|d| {
                        d.execution_claimed || request.status == RequestLifecycleStatus::Running
                    })
                {
                    continue;
                }
                use super::direct_request::{DecisionOutcome, DirectFailure, DirectStatus};
                if request.direct.is_some() {
                    let (next, _outcome) = if request.status == RequestLifecycleStatus::Running
                        || request.direct.as_ref().is_some_and(|d| d.execution_claimed)
                    {
                        (
                            DirectStatus::Failed {
                                reason: DirectFailure::ObservationLost,
                            },
                            DecisionOutcome::ExecutionUnavailable,
                        )
                    } else {
                        (DirectStatus::Expired, DecisionOutcome::Expired)
                    };
                    request.transition(
                        next,
                        if recovered {
                            DecisionOutcome::Recovered
                        } else {
                            DecisionOutcome::Invalidated
                        },
                        provider_wall_time()?,
                    )?;
                } else {
                    // Historical non-direct records retain their startup semantics.
                    request.status = RequestLifecycleStatus::Invalidated;
                }
            }
        }
        self.write_state(&state)?;
        Ok(state)
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn upsert_operation(
        &mut self,
        state: &ProviderState,
        operation: OperationPolicy,
    ) -> Result<ProviderState, ProviderError> {
        self.upsert_operation_guarded(state, operation, || true)
    }
    pub(crate) fn upsert_operation_guarded(
        &mut self,
        state: &ProviderState,
        operation: OperationPolicy,
        still_authorized: impl Fn() -> bool,
    ) -> Result<ProviderState, ProviderError> {
        state.validate()?;
        let mut updated = state.clone();
        if let Some(existing) = updated
            .operations
            .iter_mut()
            .find(|existing| existing.id() == operation.id())
        {
            *existing = operation;
        } else {
            updated.operations.push(operation);
        }
        updated.validate()?;
        self.write_state_guarded(&updated, still_authorized)?;
        Ok(updated)
    }
    fn state_path(&self) -> PathBuf {
        self.root.join(STATE_FILE)
    }
    fn temp_path(&self) -> PathBuf {
        self.root.join(TEMP_FILE)
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn poison_for_test(&mut self) {
        self.poisoned = true;
    }
    fn ensure_healthy(&self) -> Result<(), ProviderError> {
        if self.poisoned {
            Err(error(ProviderDiagnostic::UnsafeState))
        } else {
            Ok(())
        }
    }
}

fn error(diagnostic: ProviderDiagnostic) -> ProviderError {
    ProviderError::new(diagnostic)
}
pub(crate) fn provider_wall_time() -> Result<u64, ProviderError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_error| error(ProviderDiagnostic::InvalidState))
}
fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn try_lock_exclusive(file: &File) -> Result<(), ProviderError> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(error(ProviderDiagnostic::PersistenceFailure))
    }
}
/// The installer creates `state/` empty (provider-owned 0700). The offline setup
/// modes (`--setup-provider-tls`, `--companion-issue-and-enroll`) run before the
/// provider ever started, and the stopped-provider lock they take lives in the
/// store: when neither the lock nor the state file exists yet, create both exactly
/// as the provider's first start does in a directory it creates itself. Anything
/// else (one of the two present, another owner or mode) is left to the provider's
/// own validation. Returns whether the store was created.
pub(crate) fn initialize_existing_root(root: &Path) -> Result<bool, ProviderError> {
    let owner_uid = current_uid();
    validate_dir(root, owner_uid, true)?;
    let absent = |name: &str| matches!(fs::symlink_metadata(root.join(name)), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    if !(absent(LOCK_FILE) && absent(STATE_FILE)) {
        return Ok(false);
    }
    create_lock_and_state(root, owner_uid)?;
    Ok(true)
}
fn create_initial_layout(root: &Path, owner_uid: u32) -> Result<(), ProviderError> {
    let parent = root
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| error(ProviderDiagnostic::UnsafeState))?;
    validate_dir(parent, owner_uid, false)?;
    fs::create_dir(root).map_err(|_error| error(ProviderDiagnostic::UnsafeState))?;
    fs::set_permissions(root, fs::Permissions::from_mode(PRIVATE_DIR_MODE))
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    create_lock_and_state(root, owner_uid)
}
fn create_lock_and_state(root: &Path, owner_uid: u32) -> Result<(), ProviderError> {
    validate_dir(root, owner_uid, true)?;
    let lock_path = root.join(LOCK_FILE);
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    lock.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
        .and_then(|()| lock.sync_all())
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    write_initial_state(root, owner_uid)
}
fn write_initial_state(root: &Path, owner_uid: u32) -> Result<(), ProviderError> {
    let state = ProviderState::initial();
    let encoded = serde_json::to_vec(&state)
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    let temporary = root.join(TEMP_FILE);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))
        .and_then(|()| file.write_all(&encoded))
        .and_then(|()| file.sync_all())
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    validate_open_file(&file, PRIVATE_FILE_MODE, owner_uid)?;
    fs::rename(&temporary, root.join(STATE_FILE))
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    sync_directory(root)
}
fn sync_directory(root: &Path) -> Result<(), ProviderError> {
    File::open(root)
        .and_then(|directory| directory.sync_all())
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))
}
fn remove_stale_private_temp(path: &Path, owner_uid: u32) -> Result<(), ProviderError> {
    if path.exists() {
        validate_regular_file(path, PRIVATE_FILE_MODE, owner_uid)?;
        fs::remove_file(path).map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    }
    Ok(())
}
fn validate_layout(root: &Path, owner_uid: u32) -> Result<(), ProviderError> {
    validate_dir(root, owner_uid, true)?;
    validate_regular_file(&root.join(STATE_FILE), PRIVATE_FILE_MODE, owner_uid)?;
    validate_regular_file(&root.join(LOCK_FILE), PRIVATE_FILE_MODE, owner_uid)
}
fn validate_dir(
    path: &Path,
    owner_uid: u32,
    exact_private_mode: bool,
) -> Result<(), ProviderError> {
    #[cfg(target_os = "macos")]
    let _checked = crate::adapters::native::platform::open_no_writers(path, false)
        .map_err(|_error| error(ProviderDiagnostic::UnsafeState))?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_error| error(ProviderDiagnostic::UnsafeState))?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != owner_uid
        || if exact_private_mode {
            metadata.mode() & 0o777 != PRIVATE_DIR_MODE
        } else {
            metadata.mode() & 0o022 != 0
        }
    {
        Err(error(ProviderDiagnostic::UnsafeState))
    } else {
        Ok(())
    }
}
fn validate_regular_file(path: &Path, mode: u32, owner_uid: u32) -> Result<(), ProviderError> {
    #[cfg(target_os = "macos")]
    let _checked = crate::adapters::native::platform::open_no_writers(path, false)
        .map_err(|_error| error(ProviderDiagnostic::UnsafeState))?;
    let metadata =
        fs::symlink_metadata(path).map_err(|_error| error(ProviderDiagnostic::InvalidState))?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o777 != mode
    {
        Err(error(ProviderDiagnostic::UnsafeState))
    } else {
        Ok(())
    }
}
fn open_existing(path: &Path, write: bool) -> Result<File, ProviderError> {
    let mut options = OpenOptions::new();
    options
        .read(!write)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW);
    options.open(path).map_err(|_error| {
        error(if write {
            ProviderDiagnostic::PersistenceFailure
        } else {
            ProviderDiagnostic::InvalidState
        })
    })
}
fn validate_open_file(file: &File, mode: u32, owner_uid: u32) -> Result<(), ProviderError> {
    #[cfg(target_os = "macos")]
    crate::adapters::native::platform::no_acl(file)
        .map_err(|_error| error(ProviderDiagnostic::UnsafeState))?;
    let metadata = file
        .metadata()
        .map_err(|_error| error(ProviderDiagnostic::PersistenceFailure))?;
    if !metadata.file_type().is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o777 != mode
    {
        Err(error(ProviderDiagnostic::UnsafeState))
    } else {
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::access::policy::{
        ApprovedImage, ArgumentSpec, CredentialUse, LoginCredentialDraft, LoginField,
        LoginFieldMapping, OperationPolicyDraft, test_approved_image,
    };
    use std::os::unix::fs::{PermissionsExt, symlink};
    fn temp() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        temp
    }
    fn operation(image: &ApprovedImage, target: &str) -> OperationPolicy {
        OperationPolicy::from_draft(
            OperationPolicyDraft {
                update: None,
                require_password: false,
                create: None,
                ssh: None,
                id: "deploy-homelab".into(),
                description: "Deploy homelab".into(),
                image_id: image.id().into(),
                targets: vec![target.into()],
                arguments: vec![ArgumentSpec::Target],
                credentials: vec![LoginCredentialDraft {
                    namespace: None,
                    item_id: "11111111-1111-1111-1111-111111111111".into(),
                    label: "deployment login".into(),
                    use_type: CredentialUse::Login,
                    field_mappings: vec![LoginFieldMapping {
                        field: LoginField::Password,
                        environment: "DEPLOY_PASSWORD".into(),
                    }],
                }],
            },
            image,
        )
        .unwrap()
    }
    #[test]
    fn state_and_stable_lock_are_private() {
        let temp = temp();
        let root = temp.path().join("provider");
        let _store = ProviderStore::open(&root).unwrap();
        assert_eq!(
            fs::metadata(root.join(LOCK_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            PRIVATE_FILE_MODE
        );
        assert_eq!(
            fs::metadata(root.join(STATE_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            PRIVATE_FILE_MODE
        );
    }
    #[test]
    fn empty_legacy_v1_state_loads_with_an_empty_image_registry() {
        let temp = temp();
        let root = temp.path().join("provider");
        let store = ProviderStore::open(&root).unwrap();
        drop(store);
        fs::write(
            root.join(STATE_FILE),
            br#"{"schema_version":1,"lifecycle_epoch":0,"pairings":[],"operations":[],"requests":[]}"#,
        )
        .unwrap();
        fs::set_permissions(
            root.join(STATE_FILE),
            fs::Permissions::from_mode(PRIVATE_FILE_MODE),
        )
        .unwrap();
        assert!(ProviderStore::open(&root).is_ok());
    }
    #[test]
    fn legacy_populated_bindings_require_reprovisioning_without_rewriting_state() {
        let temp = temp();
        let root = temp.path().join("provider");
        let mut store = ProviderStore::open(&root).unwrap();
        let image = test_approved_image(temp.path(), "deploy-image");
        let mut state = store.read_state().unwrap();
        state.approved_images.push(image.clone());
        state.operations.push(operation(&image, "staging"));
        store.write_state(&state).unwrap();
        drop(store);
        let complete = serde_json::to_value(state).unwrap();
        for (collection, nested) in [("approved_images", false), ("operations", true)] {
            for missing in ["execution_root", "profile"] {
                let mut legacy = complete.clone();
                let image = if nested {
                    &mut legacy[collection][0]["image"]
                } else {
                    &mut legacy[collection][0]
                };
                image.as_object_mut().unwrap().remove(missing);
                let bytes = serde_json::to_vec(&legacy).unwrap();
                fs::write(root.join(STATE_FILE), &bytes).unwrap();
                assert_eq!(
                    ProviderStore::open(&root).unwrap_err().diagnostic(),
                    ProviderDiagnostic::InvalidState
                );
                assert_eq!(fs::read(root.join(STATE_FILE)).unwrap(), bytes);
            }
        }
    }

    #[test]
    fn registry_root_changes_do_not_match_a_previously_bound_operation() {
        let temp = temp();
        let nested = temp.path().join("images");
        fs::create_dir(&nested).unwrap();
        let image = test_approved_image(&nested, "deploy-image");
        let mut state = ProviderState::initial();
        state.operations.push(operation(&image, "staging"));
        let mut changed = serde_json::to_value(image).unwrap();
        changed["execution_root"] = serde_json::json!(temp.path());
        state
            .approved_images
            .push(serde_json::from_value(changed).unwrap());
        assert_eq!(
            state.validate().unwrap_err().diagnostic(),
            ProviderDiagnostic::InvalidState
        );
    }

    #[test]
    fn replacement_preserves_a_complete_state_and_lock_excludes_second_writer() {
        let temp = temp();
        let root = temp.path().join("provider");
        let mut store = ProviderStore::open(&root).unwrap();
        let mut state = store.read_state().unwrap();
        state.lifecycle_epoch = 9;
        store.write_state(&state).unwrap();
        assert_eq!(store.read_state().unwrap().lifecycle_epoch, 9);
        assert_eq!(
            ProviderStore::open(&root).unwrap_err().diagnostic(),
            ProviderDiagnostic::PersistenceFailure
        );
    }
    #[test]
    fn symlinked_lock_or_state_fails_closed() {
        let temp = temp();
        let root = temp.path().join("provider");
        let store = ProviderStore::open(&root).unwrap();
        drop(store);
        let outside = temp.path().join("outside");
        fs::write(&outside, b"x").unwrap();
        fs::remove_file(root.join(LOCK_FILE)).unwrap();
        symlink(&outside, root.join(LOCK_FILE)).unwrap();
        assert_eq!(
            ProviderStore::open(&root).unwrap_err().diagnostic(),
            ProviderDiagnostic::UnsafeState
        );
    }

    #[test]
    fn state_validation_rejects_bad_versions_duplicate_ids_and_unbound_operations() {
        let temp = temp();
        let image = test_approved_image(temp.path(), "deploy-image");
        let policy = operation(&image, "staging");

        let mut invalid = ProviderState::initial();
        invalid.schema_version = STATE_SCHEMA_VERSION + 1;
        assert_eq!(
            invalid.validate().unwrap_err().diagnostic(),
            ProviderDiagnostic::InvalidState
        );

        let mut invalid = ProviderState::initial();
        invalid.approved_images = vec![image.clone(), image.clone()];
        assert_eq!(
            invalid.validate().unwrap_err().diagnostic(),
            ProviderDiagnostic::InvalidState
        );

        let mut invalid = ProviderState::initial();
        invalid.approved_images.push(image.clone());
        invalid.operations = vec![policy.clone(), policy];
        assert_eq!(
            invalid.validate().unwrap_err().diagnostic(),
            ProviderDiagnostic::InvalidState
        );

        let mut invalid = ProviderState::initial();
        invalid.operations.push(operation(&image, "staging"));
        assert_eq!(
            invalid.validate().unwrap_err().diagnostic(),
            ProviderDiagnostic::InvalidState
        );
    }

    #[test]
    fn invalidation_changes_only_unexecuted_request_lifecycle_states() {
        let temp = temp();
        let root = temp.path().join("provider");
        let mut store = ProviderStore::open(&root).unwrap();
        let mut state = store.read_state().unwrap();
        state.requests = vec![
            RequestRecord {
                id: "pending".into(),
                status: RequestLifecycleStatus::Pending,
                direct: None,
            },
            RequestRecord {
                id: "approved".into(),
                status: RequestLifecycleStatus::Approved,
                direct: None,
            },
            RequestRecord {
                id: "running".into(),
                status: RequestLifecycleStatus::Running,
                direct: None,
            },
            RequestRecord {
                id: "invalidated".into(),
                status: RequestLifecycleStatus::Invalidated,
                direct: None,
            },
            RequestRecord {
                id: "completed".into(),
                status: RequestLifecycleStatus::Completed,
                direct: None,
            },
            RequestRecord {
                id: "failed".into(),
                status: RequestLifecycleStatus::Failed,
                direct: None,
            },
        ];
        store.write_state(&state).unwrap();

        let updated = store.invalidate_unexecuted().unwrap();
        assert_eq!(updated.lifecycle_epoch, 1);
        assert_eq!(
            updated
                .requests
                .iter()
                .map(|request| request.status)
                .collect::<Vec<_>>(),
            vec![
                RequestLifecycleStatus::Invalidated,
                RequestLifecycleStatus::Invalidated,
                RequestLifecycleStatus::Invalidated,
                RequestLifecycleStatus::Invalidated,
                RequestLifecycleStatus::Completed,
                RequestLifecycleStatus::Failed,
            ]
        );
    }

    #[test]
    fn upsert_replaces_only_the_matching_operation_id() {
        let temp = temp();
        let root = temp.path().join("provider");
        let mut store = ProviderStore::open(&root).unwrap();
        let image = test_approved_image(temp.path(), "deploy-image");
        let mut state = store.read_state().unwrap();
        state.approved_images.push(image.clone());
        store.write_state(&state).unwrap();

        let first = operation(&image, "staging");
        let state = store.upsert_operation(&state, first.clone()).unwrap();
        let replacement = operation(&image, "production");
        let updated = store.upsert_operation(&state, replacement.clone()).unwrap();
        assert_eq!(updated.operations, vec![replacement]);
        assert_ne!(updated.operations[0].revision(), first.revision());
        assert_eq!(store.read_state().unwrap(), updated);
    }

    #[test]
    fn persistence_helpers_fail_closed_for_invalid_sync_or_stale_temp() {
        let temp = temp();
        assert_eq!(
            sync_directory(&temp.path().join("missing"))
                .unwrap_err()
                .diagnostic(),
            ProviderDiagnostic::PersistenceFailure
        );

        let stale = temp.path().join(TEMP_FILE);
        fs::write(&stale, b"old state").unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
        remove_stale_private_temp(&stale, current_uid()).unwrap();
        assert!(!stale.exists());

        let outside = temp.path().join("outside");
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, &stale).unwrap();
        assert_eq!(
            remove_stale_private_temp(&stale, current_uid())
                .unwrap_err()
                .diagnostic(),
            ProviderDiagnostic::UnsafeState
        );
    }

    #[test]
    fn post_rename_durability_failure_poisoning_blocks_stale_state_use() {
        let temp = temp();
        let root = temp.path().join("provider");
        let mut store = ProviderStore::open(&root).unwrap();
        store.poison_for_test();
        assert_eq!(
            store.read_state().unwrap_err().diagnostic(),
            ProviderDiagnostic::UnsafeState
        );
        assert_eq!(
            store
                .write_state(&ProviderState::initial())
                .unwrap_err()
                .diagnostic(),
            ProviderDiagnostic::UnsafeState
        );
    }

    #[test]
    fn directory_and_file_validation_reject_every_unsafe_shape() {
        let temp = temp();
        let directory = temp.path().join("directory");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(PRIVATE_DIR_MODE)).unwrap();
        let regular = temp.path().join("regular");
        fs::write(&regular, b"state").unwrap();
        fs::set_permissions(&regular, fs::Permissions::from_mode(PRIVATE_DIR_MODE)).unwrap();
        let link = temp.path().join("link");
        symlink(&regular, &link).unwrap();

        for (path, exact_private_mode) in [(&regular, true), (&link, true), (&directory, true)] {
            assert!(validate_dir(path, current_uid() + 1, exact_private_mode).is_err());
        }
        assert!(validate_dir(&regular, current_uid(), true).is_err());
        assert!(validate_dir(&link, current_uid(), true).is_err());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_dir(&directory, current_uid(), true).is_err());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(validate_dir(&directory, current_uid(), false).is_err());

        assert!(validate_regular_file(&link, PRIVATE_FILE_MODE, current_uid()).is_err());
        fs::set_permissions(&regular, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
        assert!(validate_regular_file(&directory, PRIVATE_FILE_MODE, current_uid()).is_err());
        assert!(validate_regular_file(&regular, PRIVATE_FILE_MODE, current_uid() + 1).is_err());
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(validate_regular_file(&regular, PRIVATE_FILE_MODE, current_uid()).is_err());
    }

    #[test]
    fn opened_handles_are_revalidated_as_regular_private_owner_files() {
        let temp = temp();
        let regular = temp.path().join("regular");
        fs::write(&regular, b"state").unwrap();
        fs::set_permissions(&regular, fs::Permissions::from_mode(PRIVATE_FILE_MODE)).unwrap();
        let file = File::open(&regular).unwrap();
        assert!(validate_open_file(&file, PRIVATE_FILE_MODE, current_uid() + 1).is_err());
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(validate_open_file(&file, PRIVATE_FILE_MODE, current_uid()).is_err());

        let directory = File::open(temp.path()).unwrap();
        assert!(validate_open_file(&directory, PRIVATE_FILE_MODE, current_uid()).is_err());
    }
}

#[cfg(test)]
mod writer_lock_tests {
    use super::*;
    /// `dup` stands in for a child spawned by another thread: it references the
    /// same open file description until its exec, after the store has gone.
    #[test]
    fn released_writer_lock_is_free_while_another_reference_remains() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(LOCK_FILE);
        File::create(&path).unwrap();
        let lock = open_existing(&path, true).unwrap();
        try_lock_exclusive(&lock).unwrap();
        let shared = lock.try_clone().unwrap();
        drop(WriterLock(lock));
        let reopened = open_existing(&path, true).unwrap();
        assert!(try_lock_exclusive(&reopened).is_ok());
        drop(shared);
    }
}
