//! Root's file access (`files.rs`).

use super::support::{BUILDER_SYSUSERS, Machine, OPERATOR_TMPFILES, RECEIPT};
use crate::files;
use std::os::unix::fs::symlink;

#[test]
fn a_writable_or_linked_ancestor_is_refused() {
    for directory in ["", "etc", "etc/tmpfiles.d", "var/lib", "run"] {
        for mode in [0o775, 0o757, 0o1777] {
            let machine = Machine::prepared();
            machine.chmod(directory, mode);
            machine.sudo(&["agents.prepare"]).refused("internal");
        }
    }
    for (directory, arguments) in [
        ("etc/sysusers.d", &["agent.create", "--name", "builder"][..]),
        ("etc/tmpfiles.d", &["agents.prepare"]),
        ("var/lib", &["agents.prepare"]),
        ("run", &["agents.prepare"]),
    ] {
        let machine = if arguments.len() == 1 {
            Machine::new()
        } else {
            Machine::prepared()
        };
        let elsewhere = machine.path("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let path = machine.path(directory);
        if path.exists() {
            std::fs::remove_dir(&path).unwrap();
        }
        symlink(&elsewhere, &path).unwrap();
        machine.sudo(arguments).refused("internal");
        assert_eq!(
            std::fs::read_dir(&elsewhere).unwrap().count(),
            0,
            "{directory}"
        );
    }
}

#[test]
fn an_ancestor_of_another_owner_is_refused() {
    let machine = Machine::new();
    let (uid, gid) = machine.layout.trusted();
    let layout = crate::layout::Layout::testing(machine.root.clone(), (uid + 1, gid));
    assert!(files::make_directory(&layout, "/etc/sysusers.d").is_err());
    assert!(files::read(&layout, "/etc/passwd", 4096).is_err());
    assert!(!machine.exists("etc/sysusers.d"));
}

#[test]
fn a_linked_shared_or_writable_receipt_or_drop_in_is_tampered() {
    for path in [RECEIPT, OPERATOR_TMPFILES, BUILDER_SYSUSERS] {
        let replace: [&dyn Fn(&Machine); 4] = [
            &|machine| {
                std::fs::rename(machine.path(path), machine.path("copy")).unwrap();
                symlink(machine.path("copy"), machine.path(path)).unwrap();
            },
            &|machine| std::fs::hard_link(machine.path(path), machine.path("copy")).unwrap(),
            &|machine| machine.chmod(path, 0o664),
            &|machine| {
                std::fs::remove_file(machine.path(path)).unwrap();
                std::fs::create_dir(machine.path(path)).unwrap();
            },
        ];
        for change in replace {
            let machine = Machine::with_builder();
            change(&machine);
            machine.sudo(&["agents.prepare"]).refused("tampered");
        }
    }
    let machine = Machine::prepared();
    let padded = format!("{}{}", machine.read(RECEIPT), " ".repeat(256 * 1024));
    machine.write(RECEIPT, &padded);
    machine.sudo(&["agents.prepare"]).refused("tampered");
}

#[test]
fn writes_replace_the_file_and_set_its_mode_and_never_follow_a_link() {
    let machine = Machine::new();
    machine.write("victim", "untouched");
    symlink(machine.path("victim"), machine.path("etc/target")).unwrap();
    symlink(machine.path("victim"), machine.path("etc/.target.vw-new")).unwrap();
    files::write(&machine.layout, "/etc/target", b"new").unwrap();
    assert_eq!(machine.read("victim"), "untouched");
    assert!(!machine.path("etc/target").is_symlink());
    assert_eq!(
        (
            machine.read("etc/target").as_str(),
            machine.mode("etc/target")
        ),
        ("new", 0o644)
    );
    files::make_directory(&machine.layout, "/etc/made/inner").unwrap();
    assert_eq!(
        (machine.mode("etc/made"), machine.mode("etc/made/inner")),
        (0o755, 0o755)
    );
}

/// The umask is the whole process's, so this runs the two writes in a child of their
/// own: this test again, with a umask the modes must not depend on.
#[test]
fn modes_do_not_depend_on_the_umask() {
    const CHILD: &str = "VW_HELPER_TEST_UMASK";
    if let Ok(umask) = std::env::var(CHILD) {
        // SAFETY: no memory is involved; the process runs only this test.
        unsafe { libc::umask(umask.parse().unwrap()) };
        let machine = Machine::new();
        files::make_directory(&machine.layout, "/etc/made").unwrap();
        files::write(&machine.layout, "/etc/made/file", b"x").unwrap();
        assert_eq!(
            (machine.mode("etc/made"), machine.mode("etc/made/file")),
            (0o755, 0o644)
        );
        return;
    }
    for umask in ["0", "63"] {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::files::modes_do_not_depend_on_the_umask"])
            .env(CHILD, umask)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&child.stdout).into_owned();
        assert!(
            child.status.success() && text.contains("1 passed"),
            "{text}"
        );
    }
}
