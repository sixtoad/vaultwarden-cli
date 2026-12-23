//! The operator's membership in vwagents: added once, removed only if the helper added it.

use super::support::{Machine, RECEIPT};

const PREPARE: [&str; 1] = ["agents.prepare"];
const UNINSTALL: [&str; 2] = ["uninstall", "--confirm"];

fn members(machine: &Machine) -> String {
    let group = machine.read("etc/group");
    let line = group
        .lines()
        .find_map(|line| line.strip_prefix("vwagents:x:990:"));
    line.unwrap().to_owned()
}

#[test]
fn the_helpers_own_membership_goes_with_it() {
    let machine = Machine::prepared();
    assert_eq!(members(&machine), "op");
    assert_eq!(
        machine.sudo(&UNINSTALL).done()["operator_membership"],
        "removed"
    );
    assert_eq!(members(&machine), "");
}

#[test]
fn one_it_found_stays() {
    let machine = Machine::new();
    machine.edit("etc/group", "vwagents:x:990:", "vwagents:x:990:op");
    machine.sudo(&PREPARE).done();
    assert_eq!(machine.receipt()["membership_added"], false);
    assert_eq!(
        machine.sudo(&UNINSTALL).done()["operator_membership"],
        "not_added"
    );
    assert_eq!(members(&machine), "op");
    assert!(
        !machine
            .calls()
            .iter()
            .any(|call| call.starts_with("gpasswd"))
    );
}

/// Nothing that runs at boot adds the operator again, so a later run has to notice.
#[test]
fn one_somebody_ended_is_reported_and_prepare_adds_it_again() {
    let machine = Machine::prepared();
    machine.edit("etc/group", "990:op", "990:");
    let status = machine.status();
    assert!(
        status
            .stdout
            .contains("op is not a member of vwagents: run agents.prepare")
    );
    machine.sudo(&PREPARE).done();
    assert_eq!(members(&machine), "op");
    machine.status().done();
}

#[test]
fn prepare_follows_a_renamed_operator() {
    // `usermod --login` renames the membership too; an edited /etc/passwd does not.
    for renamed in [true, false] {
        let machine = Machine::with_builder();
        machine.edit("etc/passwd", "\nop:", "\nnewop:");
        if renamed {
            machine.edit("etc/group", "990:op,", "990:newop,");
        }
        machine
            .sudo(&["agent.create", "--name", "second"])
            .refused("operator_mismatch");
        machine.sudo(&PREPARE).done();
        assert_eq!(machine.receipt()["operator"]["name"], "newop");
        assert!(!members(&machine).split(',').any(|name| name == "op"));
        assert!(members(&machine).contains("newop"));
        machine.status().done();
        machine.sudo(&["agent.create", "--name", "second"]).done();
        machine.sudo(&UNINSTALL).done();
        assert!(!members(&machine).contains("newop"));
    }
}

/// Never somebody else's membership: the name or the UID may have a new owner.
#[test]
fn another_accounts_membership_is_reported_and_stays() {
    for (from, to, expected) in [
        ("op:x:1000", "op:x:1005", "kept: op is another account"),
        (
            "op:x:1000",
            "bob:x:1000",
            "kept: UID 1000 was op and is bob now",
        ),
    ] {
        let machine = Machine::prepared();
        machine.edit("etc/passwd", from, to);
        let name = to.split(':').next().unwrap();
        machine.edit("etc/group", "990:op", &format!("990:{name}"));
        let reply = machine.sudo(&UNINSTALL).done();
        let what = reply["operator_membership"].as_str().unwrap();
        assert!(what.starts_with(expected), "{what}");
        assert_eq!(members(&machine), name);
    }
}

#[test]
fn a_failed_removal_is_reported_and_can_be_repeated() {
    let machine = Machine::prepared();
    machine.fail("gpasswd", "exit 1");
    let reply = machine.sudo(&UNINSTALL);
    assert_eq!(reply.code, crate::cli::INCOMPLETE);
    assert!(reply.stdout.contains("sudo gpasswd --delete op vwagents"));
    assert!(machine.exists(RECEIPT));
    // The step it named works.
    machine.edit("etc/group", "990:op", "990:");
    machine.sudo(&UNINSTALL).done();
    assert!(!machine.exists(RECEIPT));
}
