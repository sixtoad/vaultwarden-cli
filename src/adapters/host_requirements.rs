//! The Linux provider's host requirements, as predicates shared by the provider's
//! own startup checks (`supervisor::manager`) and the read-only
//! `vaultwarden-accessd --check-host` report (docs/design/linux-setup-helper.md
//! §2, §4.3, §4.6). They only read: no predicate creates, changes or removes
//! anything. They are compiled on every provider platform so their rules are
//! tested on macOS too; only the Linux provider enforces them.
use crate::access::ports::ExecutionError;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// The oldest user manager whose transient-unit contract the provider relies on.
pub const MIN_SYSTEMD_VERSION: u32 = 255;
/// Linux 6.3 added `MFD_EXEC`/`F_SEAL_EXEC`, which protected delivery requires.
pub const MIN_KERNEL: (u32, u32) = (6, 3);

/// The user manager's `Version` property: its leading number must be at least 255.
pub fn supported_systemd_version(version: &str) -> bool {
    version
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|v| v >= MIN_SYSTEMD_VERSION)
}

/// `uname -r` / `/proc/sys/kernel/osrelease`, e.g. `6.8.0-45-generic`: at least 6.3.
/// A release that does not start with `<major>.<minor>` fails closed.
pub fn supported_kernel_release(release: &str) -> bool {
    let mut parts = release.trim().splitn(3, '.');
    let number = |part: Option<&str>| -> Option<u32> {
        let part = part?;
        let digits: &str = &part[..part
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(part.len())];
        digits.parse().ok()
    };
    match (number(parts.next()), number(parts.next())) {
        (Some(major), Some(minor)) => (major, minor) >= MIN_KERNEL,
        _ => false,
    }
}

/// `vm.memfd_noexec`: `0` and `1` still honour an explicit `MFD_EXEC`, which the
/// provider always passes; `2` refuses it. Anything else fails closed.
pub fn memfd_noexec_permits_exec(value: &str) -> bool {
    matches!(value.trim(), "0" | "1")
}

/// Yama `kernel.yama.ptrace_scope`. The delivery helper's child calls
/// `PTRACE_TRACEME` so its parent observes the exec event: allowed at `0` and `1`,
/// refused at `2` (admin only) and `3` (no ptrace). No Yama (`None`) allows it.
pub fn ptrace_scope_permits_traceme(value: Option<&str>) -> bool {
    value.is_none_or(|value| matches!(value.trim(), "0" | "1"))
}

/// Unified cgroup v2 is mounted at `<root>/sys/fs/cgroup`.
pub fn cgroup_v2_available(root: &Path) -> bool {
    root.join("sys/fs/cgroup/cgroup.controllers").is_file()
}

/// Owners that may hold the provider's code or its ancestors: the provider
/// itself (the home bundle) or root (a system package, design §4.3). Root-owned
/// code is strictly harder to replace than the provider's own.
pub fn trusted_owner(owner: u32, euid: u32) -> bool {
    owner == euid || owner == 0
}

/// A directory on the way to the helper or the runtime directory: a real
/// directory owned by the provider or root, without group/other write or special
/// bits; `private` additionally requires the provider's own `0700`. Every
/// ancestor is checked the same way (without `private`). A relative path is
/// refused as `UnsafePath` before any lookup, as [`checked_installation`] does.
pub fn checked_directory(path: &Path, private: bool) -> Result<(), ExecutionError> {
    if !path.is_absolute() {
        return Err(ExecutionError::UnsafePath);
    }
    let m = std::fs::symlink_metadata(path).map_err(|_error| ExecutionError::ManagerUnavailable)?;
    let uid = unsafe { libc::geteuid() };
    if !m.is_dir()
        || m.file_type().is_symlink()
        || !trusted_owner(m.uid(), uid)
        || m.mode() & 0o7022 != 0
        || (private && (m.uid() != uid || m.mode() & 0o7777 != 0o700))
    {
        return Err(ExecutionError::UnsafePath);
    }
    if let Some(parent) = path.parent()
        && parent != path
    {
        checked_directory(parent, false)?;
    }
    Ok(())
}

/// The installed delivery helper: an absolute, normalized path in a checked
/// directory, a regular non-link file owned by the provider **or root** (design
/// §4.3, L-D2), readable and executable by the provider (owner `0500` for its
/// own file, other `0005` for a root-owned one), without group/other write or
/// special bits.
pub fn checked_installation(path: &Path) -> Result<(), ExecutionError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
    {
        return Err(ExecutionError::UnsafePath);
    }
    checked_directory(path.parent().ok_or(ExecutionError::UnsafePath)?, false)?;
    let m = std::fs::symlink_metadata(path).map_err(|_error| ExecutionError::ManagerUnavailable)?;
    if !installation_file_ok(
        m.is_file() && !m.file_type().is_symlink(),
        m.uid(),
        m.mode(),
        unsafe { libc::geteuid() },
    ) {
        return Err(ExecutionError::UnsafeSource);
    }
    Ok(())
}

/// The helper file rule of [`checked_installation`] on its metadata alone, so the
/// root-owned case is testable without root. The provider must be able to read
/// and execute the file through the permission bits that actually apply to it:
/// its owner bits when it owns the file, otherwise (a root-owned file) the
/// "other" bits. Group membership is never relied on, so a root-owned `0500`,
/// `0700` or `0750` helper is refused here rather than failing every delivery
/// with `EACCES`.
pub fn installation_file_ok(regular: bool, owner: u32, mode: u32, euid: u32) -> bool {
    let usable = if owner == euid {
        mode & 0o500 == 0o500
    } else {
        mode & 0o005 == 0o005
    };
    regular && trusted_owner(owner, euid) && mode & 0o7022 == 0 && usable
}

#[cfg(test)]
#[path = "host_requirements_tests.rs"]
mod tests;
