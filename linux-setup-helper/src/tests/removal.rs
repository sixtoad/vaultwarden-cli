//! Clearing an agent: the order, what interrupts it, and records of accounts that somebody
//! else changed, deleted or replaced.

use super::support::{BUILDER_HOME, Machine, RECEIPT};
use crate::cli::{DONE, INCOMPLETE};

const REMOVE: [&str; 3] = ["uninstall", "--confirm", "--remove-agent-accounts"];
const PLAIN: [&str; 2] = ["uninstall", "--confirm"];
const LOCK: &str = "usermod --lock --expiredate 1 vwagent-builder";
const PASSWD: &str = "vwagent-builder:x:989:989:Vaultwarden Access agent builder:/var/lib/vaultwarden-access/agents/builder:/usr/sbin/nologin\n";

/// Why the only agent was kept.
#[track_caller]
fn reason(machine: &Machine, arguments: &[&str]) -> String {
    let reply = machine.sudo(arguments);
    assert!(machine.exists(RECEIPT), "{}", reply.stdout);
    let expected = if arguments == REMOVE {
        INCOMPLETE
    } else {
        DONE
    };
    assert_eq!(reply.code, expected, "{}", reply.stdout);
    let reply = reply.json();
    reply["kept_accounts"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[track_caller]
fn cleared(machine: &Machine, arguments: &[&str]) {
    let reply = machine.sudo(arguments).done();
    assert_eq!(reply["receipt"], "removed", "{reply}");
    assert!(!machine.exists(RECEIPT));
}

#[test]
fn the_account_is_locked_first_and_deleted_last() {
    let machine = Machine::with_builder();
    // The home is gone when userdel runs.
    machine.fail(
        "userdel",
        &format!("[ -e \"$root/{BUILDER_HOME}\" ] && exit 1"),
    );
    let before = machine.calls().len();
    cleared(&machine, &REMOVE);
    assert_eq!(
        machine.calls()[before..],
        [
            "gpasswd --delete op vwagents",
            LOCK,
            "userdel vwagent-builder"
        ]
    );
}

#[test]
fn running_programs_keep_everything_but_the_account_is_locked() {
    let machine = Machine::with_builder();
    machine.write(&format!("{BUILDER_HOME}/file"), "x");
    machine.start(77, 989);
    machine.start(78, 1000);
    let why = reason(&machine, &REMOVE);
    assert!(why.contains("1 running program(s) (PID 77)"), "{why}");
    assert_eq!(machine.calls().last().unwrap(), LOCK);
    assert_eq!(machine.receipt()["agents"][0]["state"], "disabled");
    assert!(machine.exists(&format!("{BUILDER_HOME}/file")));
    machine.end(77);
    cleared(&machine, &REMOVE);
}

/// If the processes cannot be seen, there may be some.
#[test]
fn an_unreadable_proc_is_not_no_process() {
    let machine = Machine::with_builder();
    std::fs::remove_dir_all(machine.path("proc/1")).unwrap();
    assert!(reason(&machine, &REMOVE).contains("/proc shows no process"));
    std::fs::remove_dir(machine.path("proc")).unwrap();
    assert!(reason(&machine, &REMOVE).contains("/proc"));
    assert!(machine.exists(BUILDER_HOME));
}

/// A run that dies after any step is finished by the next one.
#[test]
fn a_removal_resumes_after_each_step() {
    let receipt_of = |machine: &Machine| machine.read(RECEIPT);
    // Locked, not recorded.
    let machine = Machine::with_builder();
    let active = receipt_of(&machine);
    machine
        .sudo(&["agent.disable", "--name", "builder", "--acknowledge"])
        .done();
    machine.write(RECEIPT, &active);
    cleared(&machine, &REMOVE);
    // Inside the home: half of it is gone.
    let machine = Machine::with_builder();
    std::fs::create_dir_all(machine.path(&format!("{BUILDER_HOME}/.vw-removing-1/x"))).unwrap();
    cleared(&machine, &REMOVE);
    // The home is gone, the account is not.
    let machine = Machine::with_builder();
    machine.fail("userdel", "echo 'is logged in' >&2; exit 8");
    let why = reason(&machine, &REMOVE);
    assert!(
        why.contains("exit 8") && why.contains("is logged in"),
        "{why}"
    );
    assert!(!machine.exists(BUILDER_HOME));
    machine.repair("userdel");
    cleared(&machine, &REMOVE);
    // The account is gone, its group is not.
    let machine = Machine::with_builder();
    machine.fail(
        "userdel",
        "sed /^vwagent/d \"$passwd\" >\"$passwd.x\"; mv \"$passwd.x\" \"$passwd\"; exit 0",
    );
    machine.fail("groupdel", "exit 1");
    assert!(reason(&machine, &REMOVE).contains("groupdel"));
    machine.repair("groupdel");
    cleared(&machine, &REMOVE);
    assert!(!machine.read("etc/group").contains("vwagent-builder:"));
    // Everything is gone, its record is not.
    let machine = Machine::with_builder();
    let active = receipt_of(&machine);
    cleared(&machine, &REMOVE);
    std::fs::create_dir_all(machine.path("var/lib/vaultwarden-access")).unwrap();
    machine.chmod("var/lib/vaultwarden-access", 0o755);
    machine.write(RECEIPT, &active);
    cleared(&machine, &PLAIN);
}

/// Its exit code 0 alone would drop the record of an account that is still there.
#[test]
fn a_userdel_that_did_nothing_keeps_the_record() {
    let machine = Machine::with_builder();
    machine.fail("userdel", "exit 0");
    assert!(reason(&machine, &REMOVE).contains("did not remove the account"));
    assert!(machine.read("etc/passwd").contains("vwagent-builder"));
    machine.repair("userdel");
    cleared(&machine, &REMOVE);
}

#[test]
fn a_leftover_temporary_receipt_does_not_keep_the_state_directory() {
    let machine = Machine::prepared();
    let left = "var/lib/vaultwarden-access/.setup-receipt.json.vw-new";
    machine.write(left, "{\"half");
    // Uninstall rewrites the receipt, so a crash in its last write is the only way.
    crate::files::remove(&machine.layout, crate::layout::RECEIPT).unwrap();
    assert!(!machine.exists(left) && !machine.exists(RECEIPT));
}

/// userdel keeps the group when login.defs says so.
#[test]
fn the_agents_group_goes_too_and_another_one_is_named() {
    for (gid, foreign) in [("989", false), ("950", true)] {
        let machine = Machine::with_builder();
        machine.edit("etc/passwd", PASSWD, "");
        machine.edit(
            "etc/group",
            "vwagent-builder:x:989:",
            &format!("vwagent-builder:x:{gid}:"),
        );
        std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
        if foreign {
            // agent.create would refuse the name for ever, so the record stays until then.
            let why = reason(&machine, &PLAIN);
            assert!(why.contains("sudo groupdel vwagent-builder"), "{why}");
            machine.edit("etc/group", "vwagent-builder:x:950:", "x:x:950:");
        }
        cleared(&machine, &PLAIN);
        assert!(!machine.read("etc/group").contains("vwagent-builder:x"));
    }
}

#[test]
fn an_account_somebody_deleted_is_cleared_with_its_home() {
    let machine = Machine::with_builder();
    machine.edit("etc/passwd", PASSWD, "");
    assert!(reason(&machine, &PLAIN).contains("--remove-agent-accounts"));
    cleared(&machine, &REMOVE);
    assert!(!machine.exists(BUILDER_HOME));
    assert!(
        !machine
            .calls()
            .iter()
            .any(|call| call.starts_with("userdel"))
    );
}

/// Its UID belongs to another package now, so its home may, too.
#[test]
fn a_reused_uid_keeps_the_home_until_somebody_removed_it() {
    let machine = Machine::with_builder();
    machine.edit("etc/passwd", "vwagent-builder:x:989", "postfix:x:989");
    for arguments in [&REMOVE[..], &PLAIN] {
        let why = reason(&machine, arguments);
        assert!(why.contains("UID 989 now belongs to postfix"), "{why}");
        assert!(
            why.contains(
                "sudo rm -rf --one-file-system /var/lib/vaultwarden-access/agents/builder"
            )
        );
        assert!(machine.exists(BUILDER_HOME));
    }
    std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    cleared(&machine, &PLAIN);
    assert!(machine.read("etc/passwd").contains("postfix:x:989"));
}

/// systemd-sysusers makes a deleted account again at the next boot, with the next free UID,
/// and systemd-tmpfiles gives it the old home.
#[test]
fn an_account_recreated_with_another_uid_is_cleared_after_the_named_steps() {
    let machine = Machine::with_builder();
    machine.edit("etc/passwd", ":989:989:", ":988:988:");
    machine.edit(
        "etc/group",
        "vwagent-builder:x:989:",
        "vwagent-builder:x:988:",
    );
    machine.append(
        ".owners",
        "/var/lib/vaultwarden-access/agents/builder 988 988",
    );
    for arguments in [&REMOVE[..], &PLAIN] {
        let why = reason(&machine, arguments);
        assert!(
            why.contains("sudo userdel vwagent-builder and sudo rm -rf --one-file-system /var/lib/vaultwarden-access/agents/builder"),
            "{why}"
        );
    }
    assert!(machine.read("etc/passwd").contains("vwagent-builder:x:988"));
    machine.edit("etc/passwd", &PASSWD.replace("989", "988"), "");
    machine.edit("etc/group", "vwagent-builder:x:988:\n", "");
    std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    cleared(&machine, &PLAIN);
}

/// A home that is not the recorded UID's, or a link, is somebody else's.
#[test]
fn a_replaced_home_is_not_removed_and_the_account_stays_until_it_is() {
    let machine = Machine::with_builder();
    machine.append(
        ".owners",
        "/var/lib/vaultwarden-access/agents/builder 1000 1000",
    );
    let why = reason(&machine, &REMOVE);
    assert!(
        why.contains("not a directory of UID 989") && why.contains("sudo rm -rf"),
        "{why}"
    );
    assert!(machine.exists(BUILDER_HOME));
    assert!(
        !machine
            .calls()
            .iter()
            .any(|call| call.starts_with("userdel"))
    );
    std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    cleared(&machine, &REMOVE);
}

/// Even one that the recorded UID owns.
#[test]
fn a_home_that_became_a_file_is_not_removed() {
    let machine = Machine::with_builder();
    std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    machine.write(BUILDER_HOME, "mine");
    let why = reason(&machine, &REMOVE);
    assert!(why.contains("sudo rm -rf"), "{why}");
    assert_eq!(machine.read(BUILDER_HOME), "mine");
}

/// A creation that died inside systemd-sysusers, or whose account somebody deleted.
#[test]
fn what_a_pending_creation_left_is_named() {
    let machine = Machine::prepared();
    machine.fail("systemd-sysusers", "exit 1");
    machine
        .sudo(&["agent.create", "--name", "builder"])
        .refused("internal");
    machine.append("etc/group", "vwagent-builder:x:950:");
    assert!(reason(&machine, &PLAIN).contains("sudo groupdel vwagent-builder"));
    machine.edit("etc/group", "vwagent-builder:x:950:\n", "");
    std::fs::create_dir(machine.path(BUILDER_HOME)).unwrap();
    assert!(reason(&machine, &REMOVE).contains("sudo rm -rf"));
    assert!(machine.exists(BUILDER_HOME));
    std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    cleared(&machine, &PLAIN);
}
