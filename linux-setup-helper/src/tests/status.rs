//! `status`: read-only, for anyone.

use super::support::{AGENTS, BUILDER_SYSUSERS, Caller, DISRUPTIVE, Machine, RECEIPT};
use crate::cli::UNHEALTHY;
use serde_json::json;

#[test]
fn reports_a_fresh_machine() {
    let machine = Machine::new();
    let before = machine.tree();
    let reply = machine.status();
    assert_eq!(reply.code, UNHEALTHY);
    assert_eq!(
        reply.json(),
        json!({
            "schema": "vw-setup-helper.status/1",
            "protocol_version": 1,
            "helper_version": crate::VERSION,
            "installed_versions": ["1.2.3"],
            "implemented_verbs": ["status", "agents.prepare", "agent.create", "agent.disable", "uninstall"],
            "operator_is_caller": false,
            "agents": [],
            "receipt": "absent",
            "problems": [],
        })
    );
    assert_eq!(machine.tree(), before);
}

#[test]
fn reports_a_complete_setup_without_changing_it() {
    let machine = Machine::with_builder();
    let (before, calls) = (machine.tree(), machine.calls());
    let report = machine.status().done();
    assert_eq!(report["operator"], json!({ "uid": 1000, "name": "op" }));
    assert_eq!(report["operator_is_caller"], true);
    assert_eq!(report["state"], "ready");
    assert_eq!(report["relogin_required"], true);
    assert_eq!(
        report["group"],
        json!({ "name": "vwagents", "gid": 990, "operator_is_member": true, "operator_session_has_group": null })
    );
    assert_eq!(
        report["socket_directory"],
        json!({ "path": "/run/vaultwarden-access/1000/agents", "ready": true })
    );
    assert_eq!(
        report["agents"],
        json!([{
            "name": "builder", "account": "vwagent-builder", "state": "active",
            "uid": 989, "gid": 989, "account_present": true, "home_present": true,
        }])
    );
    assert_eq!((machine.tree(), machine.calls()), (before, calls));
}

#[test]
fn any_caller_and_either_program_may_ask() {
    let machine = Machine::prepared();
    let ask = |caller: Caller<'_>| {
        machine.run(&caller, &["status"], b"not read").done()["operator_is_caller"].clone()
    };
    let human = |uid| Caller {
        uids: (uid, uid),
        ..Caller::sudo("1000", AGENTS)
    };
    assert_eq!(ask(human(1000)), true);
    // Another user's own environment does not make them the operator.
    assert_eq!(ask(human(1001)), false);
    assert_eq!(ask(Caller::sudo("1000", DISRUPTIVE)), true);
    assert_eq!(ask(Caller::sudo("1001", DISRUPTIVE)), false);
    assert_eq!(ask(Caller::sudo("", AGENTS).without()), false);
}

#[test]
fn names_every_problem() {
    let problem = |change: &dyn Fn(&Machine), expected: &str| {
        let machine = Machine::with_builder();
        change(&machine);
        let reply = machine.status();
        assert_eq!(reply.code, UNHEALTHY);
        let problems = reply.json()["problems"].to_string();
        assert!(problems.contains(expected), "{expected}: {problems}");
    };
    problem(
        &|machine| machine.write(BUILDER_SYSUSERS, "x"),
        "differs from what the helper wrote",
    );
    problem(
        &|machine| std::fs::remove_file(machine.path(BUILDER_SYSUSERS)).unwrap(),
        "is missing",
    );
    problem(
        &|machine| machine.chmod("run/vaultwarden-access/1000/agents", 0o777),
        "socket directory",
    );
    problem(
        &|machine| machine.write("etc/group", "vwagents:x:990:\nvwagent-builder:x:989:\n"),
        "not a member",
    );
    problem(
        &|machine| {
            let passwd = machine
                .read("etc/passwd")
                .replace("/usr/sbin/nologin", "/bin/sh");
            machine.write("etc/passwd", &passwd);
        },
        "somebody changed the home, shell or description",
    );
}

#[test]
fn an_unknown_or_broken_receipt_is_named() {
    let machine = Machine::prepared();
    let good = machine.read(RECEIPT);
    machine.write(RECEIPT, &good.replace("linux-setup/1", "linux-setup/9"));
    assert_eq!(machine.status().json()["receipt"], "unsupported");
    machine.write(RECEIPT, "{");
    assert_eq!(machine.status().json()["receipt"], "unreadable");
}
