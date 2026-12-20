//! `agent.create`.

use super::support::{BUILDER_HOME, BUILDER_SYSUSERS, BUILDER_TMPFILES, Machine};
use serde_json::json;

const CREATE: [&str; 3] = ["agent.create", "--name", "builder"];

#[test]
fn creates_a_private_no_login_account_and_repeats_without_change() {
    let machine = Machine::prepared();
    let first = machine
        .pkexec("agent.create", r#"{"name":"builder"}"#)
        .done();
    assert_eq!(
        first,
        json!({
            "name": "builder",
            "account": "vwagent-builder",
            "uid": 989,
            "gid": 989,
            "agents_gid": 990,
            "home": "/var/lib/vaultwarden-access/agents/builder",
        })
    );
    let (passwd, group, receipt) = (
        machine.read("etc/passwd"),
        machine.read("etc/group"),
        machine.receipt(),
    );
    assert!(passwd.contains(
        "vwagent-builder:x:989:989:Vaultwarden Access agent builder:/var/lib/vaultwarden-access/agents/builder:/usr/sbin/nologin\n"
    ));
    assert!(group.contains("vwagents:x:990:op,vwagent-builder\n"));
    assert_eq!(machine.mode(BUILDER_HOME), 0o700);
    assert_eq!(machine.sudo(&CREATE).done(), first);
    assert_eq!(
        (
            machine.read("etc/passwd"),
            machine.read("etc/group"),
            machine.receipt()
        ),
        (passwd, group, receipt)
    );
    let second = machine.sudo(&["agent.create", "--name", "second"]).done();
    assert_ne!(second["uid"], first["uid"]);
}

#[test]
fn needs_a_completed_prepare() {
    let machine = Machine::new();
    machine.sudo(&CREATE).refused("not_installed");
    assert_eq!(machine.calls(), [""; 0]);
}

/// systemd-sysusers and systemd-tmpfiles would take each of these over silently.
#[test]
fn whatever_already_exists_is_not_adopted() {
    let exists = |prepare: &dyn Fn(&Machine)| {
        let machine = Machine::prepared();
        prepare(&machine);
        let (before, calls) = (machine.tree(), machine.calls());
        machine.sudo(&CREATE).refused("exists");
        assert_eq!((machine.tree(), machine.calls()), (before, calls));
    };
    let append = |machine: &Machine, path: &str, line: &str| {
        machine.write(path, &format!("{}{line}\n", machine.read(path)));
    };
    exists(&|machine| {
        append(
            machine,
            "etc/passwd",
            "vwagent-builder:x:950:950::/home/x:/bin/bash",
        );
    });
    // Even one exactly like the helper's own.
    exists(&|machine| {
        append(
            machine,
            "etc/passwd",
            "vwagent-builder:x:989:989:Vaultwarden Access agent builder:/var/lib/vaultwarden-access/agents/builder:/usr/sbin/nologin",
        );
    });
    exists(&|machine| append(machine, "etc/group", "vwagent-builder:x:950:"));
    exists(&|machine| std::fs::create_dir(machine.path(BUILDER_HOME)).unwrap());
    exists(&|machine| {
        std::os::unix::fs::symlink("/home/op", machine.path(BUILDER_HOME)).unwrap();
    });
    exists(&|machine| machine.write(BUILDER_SYSUSERS, "u vwagent-builder 0\n"));
    exists(&|machine| {
        std::os::unix::fs::symlink("/nowhere", machine.path(BUILDER_TMPFILES)).unwrap();
    });
}

#[test]
fn a_recorded_account_that_changed_or_vanished_is_tampered() {
    for (from, to) in [
        (":989:989:", ":0:0:"),
        (":989:989:", ":988:989:"),
        (":989:989:", ":989:988:"),
        ("/usr/sbin/nologin", "/bin/bash"),
        (":/var/lib/vaultwarden-access/agents/builder:", ":/home/op:"),
        ("vwagent-builder:", "gone:"),
    ] {
        let machine = Machine::with_builder();
        let passwd = machine.read("etc/passwd");
        assert!(passwd.contains(from));
        machine.write("etc/passwd", &passwd.replacen(from, to, 1));
        let calls = machine.calls();
        machine.sudo(&CREATE).refused("tampered");
        machine
            .sudo(&["agent.disable", "--name", "builder", "--acknowledge"])
            .refused("tampered");
        assert_eq!(machine.calls(), calls, "{to}");
    }
}

#[test]
fn a_deleted_drop_in_or_home_is_restored() {
    let machine = Machine::with_builder();
    std::fs::remove_file(machine.path(BUILDER_SYSUSERS)).unwrap();
    std::fs::remove_dir(machine.path(BUILDER_HOME)).unwrap();
    assert_eq!(machine.status().code, 1);
    machine.sudo(&CREATE).done();
    assert!(machine.exists(BUILDER_SYSUSERS) && machine.exists(BUILDER_HOME));
}

#[test]
fn the_number_of_agents_is_bounded() {
    let machine = Machine::with_builder();
    let mut receipt = machine.receipt();
    let agents = (0..64_u32).map(|index| {
        let text = receipt["agents"][0]
            .to_string()
            .replace("builder", &format!("a{index}"));
        serde_json::from_str::<serde_json::Value>(&text).unwrap()
    });
    receipt["agents"] = agents.collect();
    machine.write(super::support::RECEIPT, &receipt.to_string());
    machine
        .sudo(&["agent.create", "--name", "more"])
        .refused("invalid_request");
}
