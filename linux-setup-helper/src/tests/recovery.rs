//! A run that died at any point is finished by the next one (§6.4). A failing tool
//! leaves exactly what a crash at that point would.

use super::support::{
    BUILDER_HOME, BUILDER_SYSUSERS, BUILDER_TMPFILES, Machine, OPERATOR_SYSUSERS,
    OPERATOR_TMPFILES, RECEIPT,
};

const CREATE: [&str; 3] = ["agent.create", "--name", "builder"];

fn forget(machine: &Machine, paths: &[&str]) {
    for path in paths {
        std::fs::remove_file(machine.path(path)).unwrap();
    }
}

#[test]
fn prepare_resumes_after_each_step() {
    for (tool, removed) in [
        // After the receipt, before or between the drop-ins.
        (
            "systemd-sysusers",
            &[OPERATOR_SYSUSERS, OPERATOR_TMPFILES][..],
        ),
        ("systemd-sysusers", &[OPERATOR_TMPFILES]),
        // After the drop-ins, before they are applied.
        ("systemd-sysusers", &[]),
        // Between the two applications.
        ("systemd-tmpfiles", &[]),
    ] {
        let machine = Machine::new();
        machine.fail(tool, "exit 1");
        machine.sudo(&["agents.prepare"]).refused("internal");
        forget(&machine, removed);
        machine.repair(tool);
        assert_eq!(machine.receipt()["state"], "preparing");
        machine.sudo(&["agents.prepare"]).done();
        assert_eq!(machine.receipt()["state"], "ready");
    }
}

#[test]
fn create_resumes_after_each_step() {
    for (tool, removed) in [
        (
            "systemd-sysusers",
            &[BUILDER_SYSUSERS, BUILDER_TMPFILES][..],
        ),
        ("systemd-sysusers", &[BUILDER_TMPFILES]),
        ("systemd-sysusers", &[]),
        // The account exists, its UID is not recorded yet.
        ("systemd-tmpfiles", &[]),
    ] {
        let machine = Machine::prepared();
        machine.fail(tool, "exit 1");
        machine.sudo(&CREATE).refused("internal");
        forget(&machine, removed);
        machine.repair(tool);
        let agent = &machine.receipt()["agents"][0];
        assert_eq!(
            (agent["state"].as_str(), agent["uid"].as_u64()),
            (Some("pending"), None)
        );
        assert_eq!(machine.status().code, 1);
        assert_eq!(machine.sudo(&CREATE).done()["uid"], 989);
        assert_eq!(machine.receipt()["agents"][0]["state"], "active");
    }
}

/// Everything was applied, only the last receipt write is missing.
#[test]
fn create_resumes_before_the_final_receipt() {
    let machine = Machine::prepared();
    machine.fail("systemd-sysusers", "exit 1");
    machine.sudo(&CREATE).refused("internal");
    let pending = machine.read(RECEIPT);
    machine.repair("systemd-sysusers");
    machine.sudo(&CREATE).done();
    let finished = machine.receipt();
    machine.write(RECEIPT, &pending);
    machine.sudo(&CREATE).done();
    assert_eq!(machine.receipt(), finished);
}

/// A pending record is no licence: an account that is not like the helper's own is not
/// taken over.
#[test]
fn a_pending_creation_does_not_adopt_a_foreign_account() {
    let machine = Machine::prepared();
    machine.fail("systemd-sysusers", "exit 1");
    machine.sudo(&CREATE).refused("internal");
    machine.repair("systemd-sysusers");
    let passwd = machine.read("etc/passwd");
    machine.write(
        "etc/passwd",
        &format!("{passwd}vwagent-builder:x:1002:1002::/home/b:/bin/bash\n"),
    );
    machine.sudo(&CREATE).refused("tampered");
    machine
        .sudo(&["agent.disable", "--name", "builder", "--acknowledge"])
        .refused("not_installed");
    let reply = machine.sudo(&["uninstall", "--confirm", "--remove-agent-accounts"]);
    assert_eq!(reply.code, crate::cli::INCOMPLETE);
    assert!(
        machine
            .read("etc/passwd")
            .contains("vwagent-builder:x:1002")
    );
}

#[test]
fn a_leftover_temporary_file_is_replaced() {
    let machine = Machine::prepared();
    machine.write(
        "var/lib/vaultwarden-access/.setup-receipt.json.vw-new",
        "{\"half",
    );
    machine.write(
        "etc/sysusers.d/.vaultwarden-access-agent-builder.conf.vw-new",
        "u half",
    );
    machine.sudo(&CREATE).done();
    assert!(
        !machine
            .tree()
            .iter()
            .any(|(name, ..)| name.ends_with(".vw-new"))
    );
}

#[test]
fn uninstall_resumes_after_userdel_or_the_home() {
    let machine = Machine::with_builder();
    machine.write(&format!("{BUILDER_HOME}/file"), "x");
    // userdel worked, then the run died: the account is gone, its home and record stay.
    machine.fail("userdel", "kill_after=1; edit() { sed \"$1\" \"$2\" >\"$2.new\" && mv \"$2.new\" \"$2\"; }; edit \"/^$1:/d\" \"$root/etc/passwd\"; exit 1");
    let remove = ["uninstall", "--confirm", "--remove-agent-accounts"];
    assert_eq!(machine.sudo(&remove).code, crate::cli::INCOMPLETE);
    assert!(machine.exists(BUILDER_HOME) && machine.exists(RECEIPT));
    machine.repair("userdel");
    let reply = machine.sudo(&remove).done();
    assert_eq!(
        reply["removed_accounts"],
        serde_json::json!(["vwagent-builder"])
    );
    assert!(!machine.exists("var/lib/vaultwarden-access"));
}
