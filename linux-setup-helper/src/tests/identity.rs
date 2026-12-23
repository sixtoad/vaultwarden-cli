//! Who may take access away, and from what: the recorded operator through pkexec, any
//! administrator under sudo, and only ever the helper's own account.

use super::support::{AGENTS, BUILDER_SYSUSERS, Caller, DISRUPTIVE, Machine};
use serde_json::json;

const CREATE: [&str; 3] = ["agent.create", "--name", "builder"];
const DISABLE: [&str; 4] = ["agent.disable", "--name", "builder", "--acknowledge"];
const DISABLE_JSON: &[u8] = br#"{"name":"builder","acknowledge":true}"#;
const LOCK: &str = "usermod --lock --expiredate 1 vwagent-builder";

/// LDAP, SSSD, systemd-homed: not there when the helper or a boot needs it.
#[test]
fn a_network_account_cannot_be_the_operator() {
    let machine = Machine::new();
    machine.write(
        "etc/passwd.network",
        "far:x:5000:5000:Far:/home/far:/bin/bash\n",
    );
    let reply = machine.run(&Caller::sudo("5000", AGENTS), &["agents.prepare"], b"");
    reply.refused("caller_refused");
    assert!(
        reply.stderr.contains("must be a local account"),
        "{}",
        reply.stderr
    );
    assert_eq!(machine.calls().len(), 0);
}

#[test]
fn another_operator_may_not_prepare_or_create() {
    let machine = Machine::with_builder();
    let before = machine.tree();
    for arguments in [&["agents.prepare"][..], &CREATE] {
        machine
            .run(&Caller::sudo("1001", AGENTS), arguments, b"")
            .refused("operator_mismatch");
    }
    for (program, verb, request) in [
        (AGENTS, "agents.prepare", &b"{}"[..]),
        (AGENTS, "agent.create", br#"{"name":"builder"}"#),
        (DISRUPTIVE, "agent.disable", DISABLE_JSON),
    ] {
        machine
            .run(&Caller::pkexec("1001", program), &[verb], request)
            .refused("operator_mismatch");
    }
    assert_eq!(machine.tree(), before);
}

/// Through pkexec an administrator's password is asked of whoever sits there, so the
/// caller must be the operator; a set `PKEXEC_UID` always means those rules.
#[test]
fn pkexec_stays_strictly_the_operators() {
    let machine = Machine::with_builder();
    let calls = machine.calls();
    let both = |pkexec, sudo| Caller {
        sudo: Some(sudo),
        ..Caller::pkexec(pkexec, DISRUPTIVE)
    };
    for caller in [
        Caller::pkexec("1001", DISRUPTIVE),
        both("1001", "1001"),
        both("1001", "1000"),
        both("", "1000"),
        Caller::pkexec("", DISRUPTIVE),
        Caller::pkexec("0", DISRUPTIVE),
    ] {
        machine
            .run(&caller, &["agent.disable"], DISABLE_JSON)
            .refused("operator_mismatch");
    }
    // Renamed: not the recorded one until agents.prepare recorded it.
    machine.edit("etc/passwd", "\nop:", "\nnewop:");
    let caller = Caller::pkexec("1000", DISRUPTIVE);
    let reply = machine.run(&caller, &["agent.disable"], DISABLE_JSON);
    reply.refused("operator_mismatch");
    assert!(reply.stderr.contains("run agents.prepare"));
    assert_eq!(machine.calls(), calls);
}

#[test]
fn any_administrator_may_take_access_away_under_sudo() {
    let administrators = [
        Caller::sudo("1001", DISRUPTIVE),
        Caller::sudo("4242", DISRUPTIVE),
        // A root login: the operator may have been the only administrator.
        Caller::sudo("", DISRUPTIVE).without(),
    ];
    let operators: [&dyn Fn(&Machine); 4] = [
        &|_| {},
        // Deleted, renamed, recreated with another UID.
        &|machine| machine.edit("etc/passwd", "op:x:1000:1000:Op:/home/op:/bin/bash\n", ""),
        &|machine| machine.edit("etc/passwd", "\nop:", "\nnewop:"),
        &|machine| machine.edit("etc/passwd", "op:x:1000", "op:x:1005"),
    ];
    for caller in administrators {
        for change in operators {
            let machine = Machine::with_builder();
            change(&machine);
            machine.run(&caller, &DISABLE, b"").done();
            assert_eq!(machine.calls().last().unwrap(), LOCK);
            machine
                .run(
                    &caller,
                    &["uninstall", "--confirm", "--remove-agent-accounts"],
                    b"",
                )
                .done();
            assert!(!machine.exists("var/lib/vaultwarden-access"));
        }
        // Still root, and still the right program file.
        let machine = Machine::with_builder();
        for (caller, class) in [
            (
                Caller {
                    uids: (1001, 1001),
                    ..caller
                },
                "denied",
            ),
            (
                Caller {
                    program: AGENTS,
                    ..caller
                },
                "caller_refused",
            ),
        ] {
            machine.run(&caller, &DISABLE, b"").refused(class);
        }
    }
}

/// The recorded name, UID and GID are the account; the rest is reported (§6.3).
#[test]
fn a_changed_home_shell_or_description_does_not_block_disabling() {
    for (from, to) in [
        ("/usr/sbin/nologin", "/bin/bash"),
        (":/var/lib/vaultwarden-access/agents/builder:", ":/home/op:"),
        ("Vaultwarden Access agent builder", "Bob"),
    ] {
        let machine = Machine::with_builder();
        machine.edit("etc/passwd", from, to);
        assert_eq!(machine.status().code, 1);
        assert_eq!(machine.sudo(&DISABLE).done()["account_changed"], true);
        assert_eq!(machine.calls().last().unwrap(), LOCK);
        assert_eq!(machine.receipt()["agents"][0]["state"], "disabled");
        machine
            .sudo(&["uninstall", "--confirm", "--remove-agent-accounts"])
            .done();
    }
}

#[test]
fn an_account_with_other_ids_is_never_touched() {
    for ids in [":0:0:", ":988:989:", ":989:988:"] {
        let machine = Machine::with_builder();
        machine.edit("etc/passwd", ":989:989:", ids);
        let calls = machine.calls();
        let reply = machine.sudo(&DISABLE);
        reply.refused("tampered");
        assert!(
            reply
                .stderr
                .contains("sudo usermod --lock --expiredate 1 vwagent-builder")
        );
        let reply = machine.sudo(&["uninstall", "--confirm", "--remove-agent-accounts"]);
        assert_eq!(reply.code, crate::cli::INCOMPLETE);
        let called = machine.calls()[calls.len()..].join("\n");
        assert_eq!(called, "gpasswd --delete op vwagents", "{ids}");
    }
}

/// A creation that died after systemd-sysusers: the account is there and can be used.
#[test]
fn a_pending_agent_whose_account_matches_can_be_disabled_and_removed() {
    let pending = || {
        let machine = Machine::prepared();
        machine.fail("systemd-tmpfiles", "exit 1");
        machine.sudo(&CREATE).refused("internal");
        machine.repair("systemd-tmpfiles");
        assert_eq!(machine.receipt()["agents"][0]["state"], "pending");
        machine
    };
    let machine = pending();
    machine.sudo(&DISABLE).done();
    let agent = &machine.receipt()["agents"][0];
    assert_eq!(
        (&agent["state"], &agent["uid"], &agent["gid"]),
        (&json!("disabled"), &json!(989), &json!(989))
    );
    for change in [false, true] {
        let machine = pending();
        if change {
            // Not provably the helper's any more.
            machine.edit("etc/passwd", "/usr/sbin/nologin", "/bin/bash");
            machine.sudo(&DISABLE).refused("tampered");
        }
        let reply = machine.sudo(&["uninstall", "--confirm", "--remove-agent-accounts"]);
        assert_eq!(reply.code == crate::cli::DONE, !change, "{}", reply.stdout);
        assert_eq!(
            machine.read("etc/passwd").contains("vwagent-builder"),
            change
        );
    }
}

/// Nothing exists to disable yet.
#[test]
fn a_pending_agent_without_an_account_is_not_installed() {
    let machine = Machine::prepared();
    machine.fail("systemd-sysusers", "exit 1");
    machine.sudo(&CREATE).refused("internal");
    machine.sudo(&DISABLE).refused("not_installed");
    assert!(machine.exists(BUILDER_SYSUSERS));
}
