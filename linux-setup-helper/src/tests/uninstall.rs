//! `uninstall` and account removal.

use super::support::{
    BUILDER_HOME, BUILDER_SYSUSERS, BUILDER_TMPFILES, Machine, OPERATOR_SYSUSERS,
    OPERATOR_TMPFILES, RECEIPT,
};
use crate::cli::INCOMPLETE;
use serde_json::json;

const PLAIN: [&str; 2] = ["uninstall", "--confirm"];
const REMOVE: [&str; 3] = ["uninstall", "--confirm", "--remove-agent-accounts"];

fn no_drop_ins(machine: &Machine) -> bool {
    ![
        OPERATOR_SYSUSERS,
        OPERATOR_TMPFILES,
        BUILDER_SYSUSERS,
        BUILDER_TMPFILES,
    ]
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
    assert!(machine.read("etc/group").contains("vwagents:x:990:op\n"));
    machine.sudo(&REMOVE).refused("not_installed");
}

#[test]
fn an_account_whose_uid_or_name_changed_is_kept() {
    for (from, to) in [
        (":989:989:", ":1001:989:"),
        ("vwagent-builder:x:989", "other2:x:989"),
    ] {
        let machine = Machine::with_builder();
        let passwd = machine.read("etc/passwd");
        machine.write("etc/passwd", &passwd.replacen(from, to, 1));
        let reply = machine.sudo(&REMOVE);
        assert_eq!(reply.code, INCOMPLETE, "{}", reply.stderr);
        assert_eq!(reply.json()["removed_accounts"], json!([]));
        assert!(machine.exists(BUILDER_HOME) && machine.exists(RECEIPT));
        assert!(
            !machine
                .calls()
                .iter()
                .any(|call| call.starts_with("userdel"))
        );
    }
}

#[test]
fn a_busy_account_keeps_its_home_and_record() {
    let machine = Machine::with_builder();
    machine.fail(
        "userdel",
        "echo 'user is currently used by process 7' >&2; exit 8",
    );
    let reply = machine.sudo(&REMOVE);
    assert_eq!(reply.code, INCOMPLETE);
    let reason = reply.json()["kept_accounts"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        reason.contains("exit 8") && reason.contains("process 7"),
        "{reason}"
    );
    assert!(machine.exists(BUILDER_HOME));
    machine.repair("userdel");
    machine.sudo(&REMOVE).done();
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
