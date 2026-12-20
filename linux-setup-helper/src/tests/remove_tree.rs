//! Removing a home whose content is hostile.

use super::support::{BUILDER_HOME, Machine};
use crate::remove_tree::{BATCH, MAX_ENTRIES, enter, entries, remove_tree};
use std::fs;
use std::os::unix::fs::symlink;

const HOME: &str = "/var/lib/vaultwarden-access/agents/builder";

fn remove(machine: &Machine) -> crate::refusal::Result<()> {
    remove_tree(&machine.layout, HOME, 989, MAX_ENTRIES)
}

#[test]
fn links_are_removed_and_never_followed() {
    let machine = Machine::with_builder();
    let victim = machine.path("victim");
    fs::create_dir_all(victim.join("inner")).unwrap();
    fs::write(victim.join("file"), "keep").unwrap();
    let home = machine.path(BUILDER_HOME);
    fs::create_dir_all(home.join("a/b")).unwrap();
    symlink(&victim, home.join("link")).unwrap();
    symlink(&victim, home.join("a/link")).unwrap();
    symlink("../../../../../victim", home.join("a/b/relative")).unwrap();
    symlink("/nowhere", home.join("dangling")).unwrap();
    fs::hard_link(victim.join("file"), home.join("a/hard")).unwrap();
    // A name the flattening would use.
    fs::create_dir(home.join(".vw-removing-1")).unwrap();
    remove(&machine).unwrap();
    assert!(!machine.exists(BUILDER_HOME));
    assert_eq!(fs::read_to_string(victim.join("file")).unwrap(), "keep");
    assert!(victim.join("inner").is_dir());
}

#[test]
fn a_home_that_is_a_link_or_anothers_is_not_removed() {
    let machine = Machine::with_builder();
    let error = remove_tree(&machine.layout, HOME, 988, MAX_ENTRIES).unwrap_err();
    assert_eq!(error.refusal.name(), "tampered");
    assert!(machine.exists(BUILDER_HOME));
    let victim = machine.path("victim");
    fs::create_dir(&victim).unwrap();
    fs::write(victim.join("file"), "keep").unwrap();
    fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    symlink(&victim, machine.path(BUILDER_HOME)).unwrap();
    assert!(remove(&machine).is_err());
    assert!(victim.join("file").exists());
    // Nothing there is nothing to do.
    fs::remove_file(machine.path(BUILDER_HOME)).unwrap();
    remove(&machine).unwrap();
}

/// Deeper than the usual descriptor limits (256 on macOS, 1024 on Linux). Its longest
/// path stays under Linux's `PATH_MAX` on purpose: if this test fails, whatever cleans up
/// the temporary directory or container must still be able to delete the tree. The same
/// with 20,000 levels runs only in CI's disposable container
/// (`scripts/linux-setup-helper-checks.sh`).
#[test]
fn a_very_deep_tree_is_removed() {
    use std::os::fd::{AsRawFd, FromRawFd};
    let machine = Machine::with_builder();
    let mut current = fs::File::open(machine.path(BUILDER_HOME)).unwrap();
    for _ in 0..1500 {
        // SAFETY: a NUL-terminated name and an open descriptor, owned by the File.
        current = unsafe {
            assert_eq!(libc::mkdirat(current.as_raw_fd(), c"d".as_ptr(), 0o700), 0);
            let next = libc::openat(current.as_raw_fd(), c"d".as_ptr(), libc::O_RDONLY);
            assert!(next >= 0);
            fs::File::from_raw_fd(next)
        };
    }
    drop(current);
    remove(&machine).unwrap();
    assert!(!machine.exists(BUILDER_HOME));
}

#[test]
fn entries_are_bounded_per_run_and_the_next_one_goes_on() {
    let machine = Machine::with_builder();
    let home = machine.path(BUILDER_HOME);
    fs::create_dir(home.join("d")).unwrap();
    for index in 0..6 {
        fs::write(home.join(format!("d/{index}")), "").unwrap();
    }
    let run = || remove_tree(&machine.layout, HOME, 989, 5);
    let error = run().unwrap_err();
    assert!(
        error.message.contains("too many entries"),
        "{}",
        error.message
    );
    assert!(machine.exists(BUILDER_HOME));
    run().unwrap();
    assert!(!machine.exists(BUILDER_HOME));
}

/// A directory may have millions of entries: they are never all in memory.
#[test]
fn a_wide_directory_is_read_in_batches() {
    let machine = Machine::with_builder();
    let home = machine.path(BUILDER_HOME);
    fs::create_dir(home.join("d")).unwrap();
    for index in 0..BATCH + 10 {
        fs::write(home.join(format!("{index}")), "").unwrap();
        fs::write(home.join(format!("d/{index}")), "").unwrap();
    }
    assert_eq!(
        entries(&fs::File::open(&home).unwrap(), BATCH)
            .unwrap()
            .len(),
        BATCH
    );
    remove(&machine).unwrap();
    assert!(!machine.exists(BUILDER_HOME));
}

/// /dev is a mount on both systems. On Linux the bind-mount check alone also has to see it
/// (the next test); this one is the whole guard.
#[test]
fn a_mount_point_is_never_entered() {
    let root = fs::File::open("/").unwrap();
    let error = enter(&root, c"dev").unwrap_err().to_string();
    assert!(error.contains("mount point"), "{error}");
    assert!(enter(&root, c"usr").is_ok());
}

/// A bind mount of the same file system has the same device number, so the kernel is
/// asked whether a directory is the root of a mount. /proc/self is not, /proc is.
#[cfg(target_os = "linux")]
#[test]
fn the_kernel_tells_a_mount_root_from_a_directory() {
    use crate::remove_tree::is_mount_root;
    let open = |path: &str| fs::File::open(path).unwrap();
    assert!(is_mount_root(&open("/proc")).unwrap());
    assert!(!is_mount_root(&open("/proc/self/fd")).unwrap());
}

/// The message names where the entry is now. A mount point fails at the same two places;
/// a directory the tests may not write to or read stands in for it.
#[test]
fn a_failure_names_a_path_that_can_be_found() {
    // SAFETY: plain system call.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for (directory, mode, named) in [
        ("locked", 0o000, "locked"),
        ("locked", 0o555, "locked/in"),
        ("a/locked", 0o555, "a/locked"),
    ] {
        let machine = Machine::with_builder();
        let home = machine.path(BUILDER_HOME);
        fs::create_dir_all(home.join(directory).join("in")).unwrap();
        let locked = format!("{BUILDER_HOME}/{directory}");
        machine.chmod(&locked, mode);
        let message = remove(&machine).unwrap_err().message;
        machine.chmod(&locked, 0o755);
        assert!(
            message.contains(&format!("\"{HOME}/{named}\"")),
            "{message}"
        );
        assert!(machine.exists(&format!("{BUILDER_HOME}/{named}")));
    }
}
