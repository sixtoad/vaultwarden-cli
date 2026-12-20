//! What cron, at and logind would still start for an agent that is gone.

use super::support::{BUILDER_HOME, Machine, RECEIPT};
use crate::cli::INCOMPLETE;
use serde_json::Value;
use std::os::unix::fs::symlink;

const REMOVE: [&str; 3] = ["uninstall", "--confirm", "--remove-agent-accounts"];
const PLAIN: [&str; 2] = ["uninstall", "--confirm"];
const CREATE: [&str; 3] = ["agent.create", "--name", "builder"];
const PASSWD: &str = "vwagent-builder:x:989:989:Vaultwarden Access agent builder:/var/lib/vaultwarden-access/agents/builder:/usr/sbin/nologin\n";
const CRONTABS: &str = "var/spool/cron/crontabs";
const CRONTAB: &str = "var/spool/cron/crontabs/vwagent-builder";
const ATJOBS: &str = "var/spool/cron/atjobs";
const LINGER: &str = "var/lib/systemd/linger/vwagent-builder";

fn owned(machine: &Machine, path: &str, uid: u32) {
    machine.append(".owners", &format!("/{path} {uid} {uid}"));
}

/// The directories as Debian's packages make them.
fn spools(machine: &Machine) {
    for path in [
        "var/spool",
        "var/spool/cron",
        CRONTABS,
        ATJOBS,
        "var/lib/systemd",
        "var/lib/systemd/linger",
    ] {
        machine.directory(path);
    }
    machine.chmod(CRONTABS, 0o1730);
    machine.chmod(ATJOBS, 0o1770);
    owned(machine, ATJOBS, 1);
}

/// `builder` with a crontab, a job and linger, and the same of somebody else.
fn scheduled() -> Machine {
    let machine = Machine::with_builder();
    spools(&machine);
    for (path, uid) in [
        (CRONTAB, 989),
        ("var/spool/cron/crontabs/op", 1000),
        ("var/spool/cron/crontabs/vwagent-builder2", 989),
        ("var/spool/cron/atjobs/a0000101", 989),
        ("var/spool/cron/atjobs/a0000201", 1000),
    ] {
        machine.write(path, "x");
        owned(&machine, path, uid);
    }
    machine.write(LINGER, "");
    machine
}

#[track_caller]
fn only_the_others_are_left(machine: &Machine) {
    for path in [CRONTAB, "var/spool/cron/atjobs/a0000101", LINGER] {
        assert!(!machine.exists(path), "{path}");
    }
    for path in [
        "var/spool/cron/crontabs/op",
        "var/spool/cron/crontabs/vwagent-builder2",
        "var/spool/cron/atjobs/a0000201",
    ] {
        assert!(machine.exists(path), "{path}");
    }
}

#[track_caller]
fn cleared(machine: &Machine, arguments: &[&str]) {
    assert_eq!(machine.sudo(arguments).done()["receipt"], "removed");
    assert!(!machine.exists(RECEIPT));
}

#[track_caller]
fn reason(machine: &Machine, arguments: &[&str]) -> String {
    let reply = machine.sudo(arguments);
    assert!(machine.exists(RECEIPT), "{}", reply.stdout);
    let kept: Value = reply.json()["kept_accounts"][0]["reason"].clone();
    kept.as_str().unwrap().to_owned()
}

#[test]
fn they_go_before_the_account() {
    let machine = scheduled();
    machine.fail(
        "userdel",
        &format!(
            "for p in {CRONTAB} {LINGER} var/spool/cron/atjobs/a0000101; do [ -e \"$root/$p\" ] && exit 1; done"
        ),
    );
    cleared(&machine, &REMOVE);
    only_the_others_are_left(&machine);
}

#[test]
fn they_stay_while_the_account_is_kept() {
    let machine = scheduled();
    assert!(reason(&machine, &PLAIN).contains("--remove-agent-accounts"));
    // A running program could put them back, so it has to end first.
    machine.start(77, 989);
    let why = reason(&machine, &REMOVE);
    assert!(
        why.contains("The account is locked; this run deleted nothing"),
        "{why}"
    );
    assert!(machine.exists(CRONTAB) && machine.exists(LINGER));
}

/// userdel by hand leaves them, and the next account of that name would run them.
#[test]
fn they_go_when_somebody_deleted_the_account() {
    for arguments in [&REMOVE[..], &PLAIN] {
        let machine = scheduled();
        machine.edit("etc/passwd", PASSWD, "");
        std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
        // Its last program could still write them.
        machine.start(77, 989);
        let why = reason(&machine, arguments);
        assert!(why.contains("The account is gone already"), "{why}");
        machine.end(77);
        cleared(&machine, arguments);
        only_the_others_are_left(&machine);
    }
}

/// The jobs of a UID that is another account's now may be that account's.
#[test]
fn jobs_of_a_reused_uid_are_not_touched() {
    let machine = scheduled();
    machine.edit("etc/passwd", "vwagent-builder:x:989", "postfix:x:989");
    std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    machine.start(77, 989);
    cleared(&machine, &PLAIN);
    assert!(machine.exists("var/spool/cron/atjobs/a0000101"));
    assert!(!machine.exists(CRONTAB) && !machine.exists(LINGER));
}

#[test]
fn what_is_not_the_agents_is_named_and_stays() {
    let changes: [&dyn Fn(&Machine); 4] = [
        &|machine| owned(machine, CRONTAB, 988),
        &|machine| {
            std::fs::remove_file(machine.path(CRONTAB)).unwrap();
            symlink("/etc/passwd", machine.path(CRONTAB)).unwrap();
        },
        &|machine| {
            std::fs::remove_file(machine.path(CRONTAB)).unwrap();
            machine.directory(CRONTAB);
        },
        &|machine| owned(machine, LINGER, 989),
    ];
    for (index, change) in changes.iter().enumerate() {
        let machine = scheduled();
        change(&machine);
        let path = if index == 3 { LINGER } else { CRONTAB };
        let reply = machine.sudo(&REMOVE);
        assert_eq!(reply.code, INCOMPLETE);
        let why = reason(&machine, &REMOVE);
        assert!(why.contains(&format!("sudo rm -r /{path}")), "{why}");
        assert!(machine.exists(path) && machine.exists(BUILDER_HOME));
        assert!(machine.read("etc/passwd").contains("vwagent-builder"));
        // The step it named works.
        let path = machine.path(path);
        std::fs::remove_file(&path)
            .or_else(|_| std::fs::remove_dir(&path))
            .unwrap();
        cleared(&machine, &REMOVE);
    }
}

/// A recreated account with another UID: the steps it names leave nothing behind.
#[test]
fn the_manual_steps_for_a_recreated_account_name_them() {
    let machine = scheduled();
    machine.edit("etc/passwd", ":989:989:", ":988:988:");
    machine.edit(
        "etc/group",
        "vwagent-builder:x:989:",
        "vwagent-builder:x:988:",
    );
    machine.write("var/spool/cron/atjobs/a0000301", "x");
    owned(&machine, "var/spool/cron/atjobs/a0000301", 988);
    let why = reason(&machine, &REMOVE);
    for step in [
        format!("sudo rm /{CRONTAB}"),
        format!("sudo rm /{LINGER}"),
        format!("sudo find /{ATJOBS} -type f -user 988 -delete"),
    ] {
        assert!(why.contains(&step), "{step}: {why}");
    }
    // Without them the messages stay short.
    let machine = Machine::with_builder();
    machine.edit("etc/passwd", ":989:989:", ":988:988:");
    let why = reason(&machine, &REMOVE);
    assert!(
        !why.contains("crontabs") && !why.contains("atjobs"),
        "{why}"
    );
}

#[test]
fn a_new_agent_never_inherits_them() {
    for path in [CRONTAB, LINGER] {
        let machine = Machine::prepared();
        spools(&machine);
        machine.write(path, "");
        let calls = machine.calls();
        let reply = machine.sudo(&CREATE);
        reply.refused("exists");
        assert!(
            reply.stderr.contains(&format!("/{path} exists")),
            "{}",
            reply.stderr
        );
        assert_eq!(machine.calls(), calls);
        std::fs::remove_file(machine.path(path)).unwrap();
        machine.sudo(&CREATE).done();
    }
}

/// Root unlinks in a directory only if nobody else could have put another one there.
#[test]
fn a_spool_directory_must_have_its_packages_owner_and_mode() {
    let changes: [&dyn Fn(&Machine); 7] = [
        &|machine| machine.chmod(CRONTABS, 0o1732),
        &|machine| machine.chmod(CRONTABS, 0o730),
        &|machine| owned(machine, CRONTABS, 1000),
        // Only at's is daemon's.
        &|machine| owned(machine, CRONTABS, 1),
        &|machine| owned(machine, ATJOBS, 1000),
        &|machine| machine.chmod("var/spool/cron", 0o775),
        &|machine| {
            std::fs::rename(machine.path(CRONTABS), machine.path("elsewhere")).unwrap();
            symlink(machine.path("elsewhere"), machine.path(CRONTABS)).unwrap();
        },
    ];
    for (index, change) in changes.iter().enumerate() {
        let machine = scheduled();
        change(&machine);
        let reply = machine.sudo(&REMOVE);
        assert_eq!(reply.code, INCOMPLETE, "{index}");
        assert!(
            machine.read("etc/passwd").contains("vwagent-builder"),
            "{index}"
        );
        assert!(machine.exists("var/spool/cron/atjobs/a0000101"), "{index}");
    }
}

/// at itself makes only files; whatever else lies there is not a job.
#[test]
fn only_files_are_jobs() {
    let machine = scheduled();
    let other = "var/spool/cron/atjobs/directory";
    machine.directory(other);
    owned(&machine, other, 989);
    cleared(&machine, &REMOVE);
    only_the_others_are_left(&machine);
    assert!(machine.exists(other));
}

/// A list that was cut off could hide a job of the agent.
#[test]
fn too_many_jobs_are_refused_with_the_command() {
    let machine = scheduled();
    for job in 0..20 {
        machine.write(&format!("{ATJOBS}/b{job}"), "x");
    }
    let why = reason(&machine, &REMOVE);
    assert!(
        why.contains("sudo find /var/spool/cron/atjobs -type f -user 989 -delete"),
        "{why}"
    );
    assert!(machine.read("etc/passwd").contains("vwagent-builder"));
}
