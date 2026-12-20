//! Removing a home whose content is hostile.

use super::support::{BUILDER_HOME, Machine};
use crate::remove_tree::remove_tree;
use std::fs;
use std::os::unix::fs::symlink;

const HOME: &str = "/var/lib/vaultwarden-access/agents/builder";

fn remove(machine: &Machine) -> crate::refusal::Result<()> {
    remove_tree(&machine.layout, HOME, 989)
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
    let error = remove_tree(&machine.layout, HOME, 988).unwrap_err();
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
/// the temporary directory or container must still be able to delete the tree.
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
