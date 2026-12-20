//! `agents.prepare`.

use super::support::{Machine, OPERATOR_SYSUSERS, OPERATOR_TMPFILES, RECEIPT};
use serde_json::json;

#[test]
fn prepares_the_operator_and_repeats_without_change() {
    let machine = Machine::new();
    let first = machine.pkexec("agents.prepare", "{}").done();
    assert_eq!(
        first,
        json!({
            "operator": { "uid": 1000, "name": "op" },
            "group": { "name": "vwagents", "gid": 990 },
            "socket_directory": "/run/vaultwarden-access/1000/agents",
            "relogin_required": true,
        })
    );
    assert!(machine.read("etc/group").contains("vwagents:x:990:op\n"));
    assert_eq!(machine.mode("run/vaultwarden-access/1000"), 0o755);
    assert_eq!(machine.mode("run/vaultwarden-access/1000/agents"), 0o750);
    let before = machine.tree();
    assert_eq!(machine.sudo(&["agents.prepare"]).done(), first);
    let after = machine.tree();
    let unchanged = |tree: &[(String, u32, Vec<u8>)]| {
        tree.iter()
            .filter(|entry| entry.0 != ".owners")
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(unchanged(&after), unchanged(&before));
    let pass = [
        "systemd-sysusers /etc/sysusers.d/vaultwarden-access-operator.conf",
        "systemd-tmpfiles --create /etc/tmpfiles.d/vaultwarden-access-operator.conf",
    ];
    assert_eq!(machine.calls(), [pass, pass].concat());
}

/// §6.5: the running user manager decides, not the group database.
#[test]
fn relogin_is_required_until_the_user_manager_has_the_group() {
    let machine = Machine::new();
    let scope = "sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/init.scope";
    std::fs::create_dir_all(machine.path(scope)).unwrap();
    machine.write(&format!("{scope}/cgroup.procs"), "77\n78\n");
    for process in ["77", "78"] {
        std::fs::create_dir(machine.path(&format!("proc/{process}"))).unwrap();
    }
    let status = |name: &str, groups: &str| {
        format!("Name:\t{name}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t{groups} \n")
    };
    machine.write("proc/77/status", &status("(sd-pam)", "990"));
    machine.write("proc/78/status", &status("systemd", "27 1000 1990"));
    assert_eq!(
        machine.sudo(&["agents.prepare"]).done()["relogin_required"],
        true
    );
    machine.write("proc/78/status", &status("systemd", "27 990 1000"));
    assert_eq!(
        machine.sudo(&["agents.prepare"]).done()["relogin_required"],
        false
    );
    assert_eq!(machine.status().done()["relogin_required"], false);
}

#[test]
fn a_drop_in_it_did_not_write_is_never_adopted() {
    for path in [OPERATOR_SYSUSERS, OPERATOR_TMPFILES] {
        let machine = Machine::prepared();
        // Even byte-identical: without a receipt it is not the helper's.
        std::fs::remove_file(machine.path(RECEIPT)).unwrap();
        let other = if path == OPERATOR_SYSUSERS {
            OPERATOR_TMPFILES
        } else {
            OPERATOR_SYSUSERS
        };
        std::fs::remove_file(machine.path(other)).unwrap();
        let calls = machine.calls();
        machine.sudo(&["agents.prepare"]).refused("exists");
        assert_eq!(machine.calls(), calls);
        assert!(!machine.exists(RECEIPT) && !machine.exists(other));
    }
}

#[test]
fn needs_the_packages_group() {
    let machine = Machine::new();
    machine.write("etc/group", "op:x:1000:\n");
    machine.sudo(&["agents.prepare"]).refused("not_installed");
    assert!(
        machine.calls().is_empty()
            && !machine.exists(OPERATOR_SYSUSERS)
            && !machine.exists(RECEIPT)
    );
}

#[test]
fn a_tool_that_did_nothing_is_noticed() {
    for tool in ["systemd-sysusers", "systemd-tmpfiles"] {
        let machine = Machine::new();
        machine.fail(tool, "exit 0");
        machine.sudo(&["agents.prepare"]).refused("internal");
        assert_eq!(machine.receipt()["state"], "preparing");
        machine
            .sudo(&["agent.create", "--name", "builder"])
            .refused("not_installed");
    }
}
