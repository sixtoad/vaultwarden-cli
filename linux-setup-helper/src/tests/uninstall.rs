//! `uninstall` and account removal.

use super::support::{
    BUILDER_HOME, BUILDER_SYSUSERS, BUILDER_TMPFILES, Machine, OPERATOR_TMPFILES, RECEIPT,
};
use serde_json::json;

const PLAIN: [&str; 2] = ["uninstall", "--confirm"];
const REMOVE: [&str; 3] = ["uninstall", "--confirm", "--remove-agent-accounts"];

fn no_drop_ins(machine: &Machine) -> bool {
    ![OPERATOR_TMPFILES, BUILDER_SYSUSERS, BUILDER_TMPFILES]
        .iter()
        .any(|path| machine.exists(path))
}

/// The record of a kept account is kept too, so it can still be removed or used again.
#[test]
fn without_the_flag_accounts_homes_and_their_record_stay() {
    let machine = Machine::with_builder();
    machine.write(&format!("{BUILDER_HOME}/work"), "x");
    let reply = machine.sudo(&PLAIN).done();
    assert_eq!(reply["removed_accounts"], json!([]));
    assert_eq!(reply["kept_accounts"][0]["account"], "vwagent-builder");
    assert_eq!(reply["receipt"], "kept");
    assert!(no_drop_ins(&machine) && !machine.exists("run/vaultwarden-access"));
    assert_eq!(machine.read(&format!("{BUILDER_HOME}/work")), "x");
    assert!(machine.read("etc/passwd").contains("vwagent-builder"));
    assert!(
        !machine
            .calls()
            .iter()
            .any(|call| call.starts_with("userdel"))
    );
    machine
        .sudo(&["agent.create", "--name", "builder"])
        .refused("not_installed");
    // Set up again: the same account, the same UID.
    machine.sudo(&["agents.prepare"]).done();
    machine.status().done();
    assert_eq!(
        machine.sudo(&["agent.create", "--name", "builder"]).done()["uid"],
        989
    );
    // Or finished later.
    machine.sudo(&PLAIN).done();
    machine.sudo(&REMOVE).done();
    assert!(!machine.exists("var/lib/vaultwarden-access"));
}

#[test]
fn with_the_flag_recorded_accounts_and_homes_go() {
    let machine = Machine::with_builder();
    let passwd = machine.read("etc/passwd");
    machine.write(
        "etc/passwd",
        &format!("{passwd}vwagent-mine:x:950:950::/home/mine:/bin/bash\n"),
    );
    let reply = machine.sudo(&REMOVE).done();
    assert_eq!(reply["removed_accounts"], json!(["vwagent-builder"]));
    assert_eq!(reply["receipt"], "removed");
    assert!(no_drop_ins(&machine) && !machine.exists("var/lib/vaultwarden-access"));
    // Nobody else's account, though it has the prefix.
    assert!(machine.read("etc/passwd").contains("vwagent-mine"));
    assert!(!machine.read("etc/passwd").contains("vwagent-builder"));
    assert_eq!(machine.calls().last().unwrap(), "userdel vwagent-builder");
    assert!(machine.read("etc/group").contains("vwagents:x:990:\n"));
    machine.sudo(&REMOVE).refused("not_installed");
}

#[test]
fn a_used_socket_directory_and_foreign_files_stay() {
    let machine = Machine::prepared();
    machine.write("run/vaultwarden-access/1000/agents/agent.sock", "");
    machine.write("var/lib/vaultwarden-access/note", "mine");
    let reply = machine.sudo(&PLAIN).done();
    assert_eq!(reply["socket_directory"], "in_use");
    assert_eq!(reply["receipt"], "removed");
    assert_eq!(machine.read("var/lib/vaultwarden-access/note"), "mine");
    assert!(!machine.exists(RECEIPT));
}

/// Setting up again after `uninstall` without account removal is healthy at once: an active
/// agent gets its drop-ins back, a disabled one needs none.
#[test]
fn a_set_up_after_uninstall_is_healthy() {
    let machine = Machine::with_builder();
    machine.sudo(&["agent.create", "--name", "second"]).done();
    machine
        .sudo(&["agent.disable", "--name", "builder", "--acknowledge"])
        .done();
    machine.status().done();
    machine.sudo(&PLAIN).done();
    machine.sudo(&["agents.prepare"]).done();
    machine.status().done();
    assert!(!machine.exists(BUILDER_SYSUSERS) && !machine.exists(BUILDER_TMPFILES));
    assert!(machine.exists("etc/sysusers.d/vaultwarden-access-agent-second.conf"));
    let agents = machine.receipt()["agents"].clone();
    assert_eq!(
        (&agents[0]["state"], &agents[1]["state"]),
        (&json!("disabled"), &json!("active"))
    );
    // Not for an account that is gone: the drop-in would make another one.
    machine.sudo(&PLAIN).done();
    machine.edit("etc/passwd", "vwagent-second:", "x:");
    machine.sudo(&["agents.prepare"]).done();
    assert!(!machine.exists("etc/sysusers.d/vaultwarden-access-agent-second.conf"));
    assert_eq!(machine.status().code, 1);
}
