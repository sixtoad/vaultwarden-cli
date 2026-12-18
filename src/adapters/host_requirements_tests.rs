use super::*;
use std::os::unix::fs::PermissionsExt;

fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// A private directory below a canonical parent (no /var symlink on macOS),
/// whose every ancestor is root- or user-owned without group/other write.
fn installation_dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path().canonicalize().unwrap();
    (dir, root)
}

fn install(dir: &Path, mode: u32) -> std::path::PathBuf {
    let helper = dir.join("vaultwarden-access-exec");
    std::fs::write(&helper, b"#!/bin/false\n").unwrap();
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(mode)).unwrap();
    helper
}

#[test]
fn incompatible_manager_versions_fail_closed() {
    for value in ["", "systemd 255", "254", "garbage", "999999999999999999999"] {
        assert!(!supported_systemd_version(value));
    }
    for value in ["255", "255.4-ubuntu", "256"] {
        assert!(supported_systemd_version(value));
    }
}

#[test]
fn kernel_release_must_be_at_least_6_3() {
    for release in [
        "6.3",
        "6.3.0",
        "6.8.0-45-generic",
        "6.10.2-arch1",
        "7.0.1\n",
    ] {
        assert!(supported_kernel_release(release), "{release}");
    }
    for release in ["", "6", "6.2.16", "6.1.0-27-amd64", "5.15.0", "x.y", "6.x"] {
        assert!(!supported_kernel_release(release), "{release}");
    }
}

#[test]
fn memfd_noexec_and_ptrace_scope_rules() {
    assert!(memfd_noexec_permits_exec("0\n"));
    assert!(memfd_noexec_permits_exec("1"));
    for value in ["2", "", "-1", "01"] {
        assert!(!memfd_noexec_permits_exec(value), "{value:?}");
    }
    assert!(ptrace_scope_permits_traceme(None));
    assert!(ptrace_scope_permits_traceme(Some("0")));
    assert!(ptrace_scope_permits_traceme(Some("1\n")));
    for value in ["2", "3", "", "x"] {
        assert!(!ptrace_scope_permits_traceme(Some(value)), "{value:?}");
    }
}

#[test]
fn cgroup_v2_is_read_from_the_given_root() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!cgroup_v2_available(dir.path()));
    std::fs::create_dir_all(dir.path().join("sys/fs/cgroup")).unwrap();
    assert!(!cgroup_v2_available(dir.path()));
    std::fs::write(
        dir.path().join("sys/fs/cgroup/cgroup.controllers"),
        "cpu io\n",
    )
    .unwrap();
    assert!(cgroup_v2_available(dir.path()));
}

/// Design §4.3 (L-D2): a root-owned helper file is accepted as a root-owned
/// ancestor already is; any other owner still is not.
#[test]
fn helper_file_may_be_owned_by_the_provider_or_root_only() {
    let provider = 1000;
    assert!(installation_file_ok(true, provider, 0o100500, provider));
    assert!(installation_file_ok(true, 0, 0o100755, provider));
    assert!(installation_file_ok(true, 0, 0o100500, 0));
    assert!(!installation_file_ok(true, 1001, 0o100500, provider));
    assert!(!installation_file_ok(true, 65534, 0o100755, provider));
    // Root ownership relaxes nothing else.
    for mode in [
        0o100775, 0o100757, 0o104755, 0o102755, 0o101755, 0o100400, 0o100100,
    ] {
        assert!(!installation_file_ok(true, 0, mode, provider), "{mode:o}");
        assert!(
            !installation_file_ok(true, provider, mode, provider),
            "{mode:o}"
        );
    }
    assert!(!installation_file_ok(false, 0, 0o100755, provider));
}

/// A root-owned helper is executed by the provider through its "other" bits:
/// owner-only modes would pass a check on the owner bits and then fail every
/// delivery with `EACCES`. Group membership is never relied on.
#[test]
fn a_root_owned_helper_must_be_readable_and_executable_by_others() {
    let provider = 1000;
    for mode in [0o100500, 0o100700, 0o100750, 0o100550, 0o100751, 0o100754] {
        assert!(!installation_file_ok(true, 0, mode, provider), "{mode:o}");
    }
    for mode in [0o100555, 0o100755, 0o100505] {
        assert!(installation_file_ok(true, 0, mode, provider), "{mode:o}");
    }
    // The provider's own file is executed through its owner bits.
    assert!(installation_file_ok(true, provider, 0o100500, provider));
    assert!(installation_file_ok(true, provider, 0o100700, provider));
    // Root running the provider owns a root-owned file.
    assert!(installation_file_ok(true, 0, 0o100500, 0));
}

/// The real filesystem path: `/usr/bin/env` is a root-owned, `0755`, regular
/// file in root-owned directories on Linux and macOS alike, exactly the shape a
/// packaged `/usr/lib/vaultwarden-access/<V>/vaultwarden-access-exec` has.
#[test]
fn a_real_root_owned_installation_is_accepted() {
    let env = Path::new("/usr/bin/env");
    let m = std::fs::symlink_metadata(env).unwrap();
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o7022 != 0 {
        eprintln!("skipping: /usr/bin/env is not a plain root-owned 0755 file here");
        return;
    }
    assert_eq!(checked_installation(env), Ok(()));
}

#[test]
fn provider_owned_installation_is_still_accepted_and_unsafe_modes_refused() {
    let (_dir, root) = installation_dir();
    let helper = install(&root, 0o500);
    assert_eq!(checked_installation(&helper), Ok(()));
    for mode in [0o520, 0o502, 0o4500, 0o2500, 0o1500, 0o400, 0o100] {
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            checked_installation(&helper),
            Err(ExecutionError::UnsafeSource),
            "{mode:o}"
        );
    }
    std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(checked_installation(&helper), Ok(()));
    // A group- or other-writable installation directory is refused.
    for mode in [0o770, 0o707] {
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            checked_installation(&helper),
            Err(ExecutionError::UnsafePath)
        );
    }
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Links, relative paths and missing files are refused.
    let link = root.join("link");
    std::os::unix::fs::symlink(&helper, &link).unwrap();
    assert_eq!(
        checked_installation(&link),
        Err(ExecutionError::UnsafeSource)
    );
    assert_eq!(
        checked_installation(Path::new("vaultwarden-access-exec")),
        Err(ExecutionError::UnsafePath)
    );
    assert_eq!(
        checked_installation(
            &root
                .join("..")
                .join(root.file_name().unwrap())
                .join("vaultwarden-access-exec")
        ),
        Err(ExecutionError::UnsafePath)
    );
    assert!(checked_installation(&root.join("absent")).is_err());
}

#[test]
fn private_directories_must_be_the_providers_own_0700() {
    let (_dir, root) = installation_dir();
    assert_eq!(checked_directory(&root, true), Ok(()));
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        checked_directory(&root, true),
        Err(ExecutionError::UnsafePath)
    );
    assert_eq!(checked_directory(&root, false), Ok(()));
    // A root-owned directory is a fine ancestor but never a private directory.
    assert_eq!(checked_directory(Path::new("/"), false), Ok(()));
    if euid() != 0 {
        assert_eq!(
            checked_directory(Path::new("/"), true),
            Err(ExecutionError::UnsafePath)
        );
    }
    // A relative path is refused up front, never looked up from the cwd.
    for relative in ["run/user/1000", ".", "relative/dir"] {
        assert_eq!(
            checked_directory(Path::new(relative), false),
            Err(ExecutionError::UnsafePath),
            "{relative}"
        );
    }
    assert!(trusted_owner(0, 1000));
    assert!(trusted_owner(1000, 1000));
    assert!(!trusted_owner(1001, 1000));
}
