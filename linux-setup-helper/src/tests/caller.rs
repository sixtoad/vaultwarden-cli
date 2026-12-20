//! Who may run what: root, the operator variables, the program file, the lock.

use super::support::{AGENTS, Caller, DISRUPTIVE, Machine, RECEIPT};
use crate::cli::USAGE;
use crate::layout::{INSTALL_DIR, Layout};
use crate::verb::{Action, Verb, is_release};
use std::path::Path;

/// §14.1: every verb has exactly one action; `status` has none.
#[test]
fn every_verb_has_one_action_and_status_none() {
    let table = [
        ("status", None),
        ("agents.prepare", Some(Action::Agents)),
        ("agent.create", Some(Action::Agents)),
        ("agent.disable", Some(Action::Disruptive)),
        ("uninstall", Some(Action::Disruptive)),
    ];
    assert_eq!(Verb::ALL.map(|verb| (verb.name(), verb.action())), table);
    for (name, _) in table {
        assert_eq!(Verb::parse(name).map(Verb::name), Some(name));
    }
    assert_eq!(Verb::parse("agents.prepare "), None);
}

/// The policy declares exactly the programs of `Action`.
#[test]
fn the_polkit_policy_names_both_programs() {
    let policy =
        include_str!("../../../packaging/linux/deb/dev.vaultwarden.access.setup.policy.in");
    let paths: Vec<_> = policy
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("<annotate key=\"org.freedesktop.policykit.exec.path\">")
        })
        .collect();
    assert_eq!(
        paths,
        Action::ALL
            .map(|action| format!("{INSTALL_DIR}/@VERSION@/{}</annotate>", action.program()))
    );
}

#[test]
fn a_verb_through_the_other_program_is_refused() {
    let machine = Machine::with_builder();
    let before = machine.tree();
    for (program, arguments) in [
        (DISRUPTIVE, &["agents.prepare"][..]),
        (DISRUPTIVE, &["agent.create", "--name", "other"]),
        (
            AGENTS,
            &["agent.disable", "--name", "builder", "--acknowledge"],
        ),
        (AGENTS, &["uninstall", "--confirm"]),
    ] {
        machine
            .run(&Caller::sudo("1000", program), arguments, b"")
            .refused("caller_refused");
    }
    for (program, verb, request) in [
        (DISRUPTIVE, "agent.create", r#"{"name":"other"}"#),
        (
            AGENTS,
            "agent.disable",
            r#"{"name":"builder","acknowledge":true}"#,
        ),
    ] {
        machine
            .run(
                &Caller::pkexec("1000", program),
                &[verb],
                request.as_bytes(),
            )
            .refused("caller_refused");
    }
    assert_eq!(machine.tree(), before);
}

#[test]
fn only_an_installed_program_file_runs_a_verb() {
    let install = Path::new("/usr/lib/vaultwarden-access");
    let action = |path: &str| Action::of_program(Path::new(path), install).ok();
    assert_eq!(
        action("/usr/lib/vaultwarden-access/0.7.4/vw-setup-helper-agents"),
        Some(Action::Agents)
    );
    assert_eq!(
        action("/usr/lib/vaultwarden-access/0.7.4/vw-setup-helper-disruptive"),
        Some(Action::Disruptive)
    );
    for path in [
        "",
        "/usr/lib/vaultwarden-access/0.7.4/vw-setup-helper",
        "/usr/lib/vaultwarden-access/0.7.4/vw-setup-helper-agents (deleted)",
        "/usr/lib/vaultwarden-access/vw-setup-helper-agents",
        "/usr/lib/vaultwarden-access/x/vw-setup-helper-agents",
        "/usr/lib/vaultwarden-access/0.7.4/x/vw-setup-helper-agents",
        "/home/op/0.7.4/vw-setup-helper-agents",
    ] {
        assert_eq!(action(path), None, "{path}");
    }
    assert!(is_release("10.0.2"));
    for text in ["", "1.2", "1.2.3.4", "1..3", "1.2.x", "v1.2.3", "1.2.3-rc1"] {
        assert!(!is_release(text), "{text}");
    }
}

#[test]
fn mutating_verbs_need_real_and_effective_root() {
    let machine = Machine::new();
    for uids in [(1000, 1000), (1000, 0), (0, 1000)] {
        let caller = Caller {
            uids,
            ..Caller::sudo("1000", AGENTS)
        };
        machine
            .run(&caller, &["agents.prepare"], b"")
            .refused("denied");
    }
    assert!(!machine.exists(RECEIPT) && machine.calls().is_empty());
}

#[test]
fn the_operator_comes_only_from_a_valid_pkexec_or_sudo_uid() {
    let machine = Machine::new();
    let sudo = |uid| Caller::sudo(uid, AGENTS);
    for caller in [
        sudo("").without(),
        sudo("0"),
        sudo(""),
        sudo("01000"),
        sudo("+1000"),
        sudo("-1"),
        sudo(" 1000"),
        sudo("1000\n"),
        sudo("op"),
        sudo("4294967295"),
        sudo("4294967296"),
        sudo("4294968296"),
        sudo("4242"),
        Caller::pkexec("0", AGENTS),
        Caller::pkexec("", AGENTS),
        Caller::pkexec("4242", AGENTS),
        Caller {
            sudo: Some("1001"),
            ..Caller::pkexec("1000", AGENTS)
        },
        Caller {
            sudo: Some("0"),
            ..Caller::pkexec("1000", AGENTS)
        },
        Caller {
            sudo: Some("1000"),
            ..Caller::pkexec("0", AGENTS)
        },
    ] {
        machine
            .run(&caller, &["agents.prepare"], b"{}")
            .refused("operator_mismatch");
    }
    assert!(!machine.exists(RECEIPT) && machine.calls().is_empty());
    // "No UID" to the system calls, even if an account claimed it.
    assert!(crate::operator::caller(None, Some("4294967295")).is_err());
    assert!(crate::operator::caller(None, Some("4294967294")).is_ok());
    // Both, agreeing: pkexec's rules, so the request is JSON.
    let both = Caller {
        sudo: Some("1000"),
        ..Caller::pkexec("1000", AGENTS)
    };
    machine
        .run(&both, &["agents.prepare"], b"")
        .refused("invalid_request");
    machine.run(&both, &["agents.prepare"], b"{}").done();
}

/// systemd splits drop-in lines on white space and expands `%`: such names never get
/// into one. sysusers.d itself accepts no others.
#[test]
fn an_operator_name_that_is_unsafe_in_a_drop_in_is_refused() {
    for name in [
        "o%u",
        "o p",
        "-",
        "op.er",
        "1op",
        "op\\x20",
        "\"op\"",
        "op$",
        "öp",
        "vwagent-x",
        "abcdefghijklmnopqrstuvwxyz123456",
    ] {
        let machine = Machine::new();
        machine.write(
            "etc/passwd",
            &format!("{name}:x:1000:1000::/home/op:/bin/bash\n"),
        );
        machine.sudo(&["agents.prepare"]).refused("caller_refused");
        assert!(
            machine.calls().is_empty() && !machine.exists(RECEIPT),
            "{name}"
        );
    }
}

#[test]
fn an_operator_sharing_another_accounts_name_or_uid_is_refused() {
    let machine = Machine::new();
    machine.write(
        "etc/passwd",
        "op:x:1005:1005::/home/op:/bin/bash\nop:x:1000:1000::/home/op:/bin/bash\n",
    );
    machine.sudo(&["agents.prepare"]).refused("caller_refused");
}

#[test]
fn another_operator_is_refused_for_every_verb() {
    let machine = Machine::with_builder();
    let before = machine.tree();
    for (program, arguments) in [
        (AGENTS, &["agents.prepare"][..]),
        (AGENTS, &["agent.create", "--name", "second"]),
        (
            DISRUPTIVE,
            &["agent.disable", "--name", "builder", "--acknowledge"],
        ),
        (DISRUPTIVE, &["uninstall", "--confirm"]),
        (
            DISRUPTIVE,
            &["uninstall", "--confirm", "--remove-agent-accounts"],
        ),
    ] {
        machine
            .run(&Caller::sudo("1001", program), arguments, b"")
            .refused("operator_mismatch");
    }
    // The same UID under another name is another account.
    let renamed = machine.read("etc/passwd").replace("\nop:", "\nnewop:");
    machine.write("etc/passwd", &renamed);
    machine
        .sudo(&["agents.prepare"])
        .refused("operator_mismatch");
    machine.write("etc/passwd", &renamed.replace("\nnewop:", "\nop:"));
    assert_eq!(machine.tree(), before);
}

#[test]
fn a_concurrent_run_is_busy_and_the_lock_is_roots_alone() {
    let machine = Machine::prepared();
    assert_eq!(machine.mode("run/vaultwarden-access-setup.lock"), 0o600);
    let held = crate::files::lock(&machine.layout, crate::layout::LOCK).unwrap();
    machine
        .sudo(&["agent.create", "--name", "builder"])
        .refused("busy");
    drop(held);
    machine.sudo(&["agent.create", "--name", "builder"]).done();
    // A lock others can open would let any local user block the helper.
    machine.chmod("run/vaultwarden-access-setup.lock", 0o644);
    machine.sudo(&["agents.prepare"]).refused("internal");
}

#[test]
fn unknown_verbs_and_options_are_usage_errors() {
    let machine = Machine::new();
    for arguments in [
        &[][..],
        &["agent.delete"],
        &["--help"],
        &["status", "--json"],
        &["agents.prepare", "--operator", "other"],
        &["agent.create"],
        &["agent.create", "builder"],
        &["agent.create", "--name", "builder", "--home", "/tmp"],
        &["agent.create", "--name", "../x"],
        &["agent.disable", "--name", "builder"],
        &["uninstall"],
        &["uninstall", "--remove-agent-accounts"],
        &["uninstall", "--confirm", "--purge"],
    ] {
        assert_eq!(machine.sudo(arguments).code, USAGE, "{arguments:?}");
    }
    // Through pkexec argv is only the verb, and uninstall does not exist.
    let caller = Caller::pkexec("1000", AGENTS);
    let reply = machine.run(&caller, &["agent.create", "--name", "builder"], b"{}");
    assert_eq!(reply.code, USAGE);
    machine
        .pkexec("uninstall", r#"{"confirm":true}"#)
        .refused("invalid_request");
    assert_eq!(machine.calls(), [""; 0]);
}

#[test]
fn production_has_one_fixed_root_owned_layout() {
    let layout = Layout::production();
    assert_eq!(layout.root(), Path::new("/"));
    assert_eq!(layout.trusted(), (0, 0));
    assert_eq!(layout.at("/etc/sysusers.d"), Path::new("/etc/sysusers.d"));
    // The only variables the program reads are the operator's.
    let sources = [
        include_str!("../main.rs"),
        include_str!("../cli.rs"),
        include_str!("../layout.rs"),
        include_str!("../files.rs"),
        include_str!("../tools.rs"),
        include_str!("../host.rs"),
        include_str!("../accounts.rs"),
        include_str!("../operator.rs"),
        include_str!("../receipt.rs"),
        include_str!("../dropins.rs"),
        include_str!("../request.rs"),
        include_str!("../remove_tree.rs"),
        include_str!("../verbs/mod.rs"),
        include_str!("../verbs/status.rs"),
        include_str!("../verbs/prepare.rs"),
        include_str!("../verbs/create.rs"),
        include_str!("../verbs/disable.rs"),
        include_str!("../verbs/uninstall.rs"),
    ]
    .concat();
    assert_eq!(sources.matches("env::var").count(), 1);
    assert_eq!(sources.matches("variable(\"").count(), 2);
    assert_eq!(sources.matches("Layout::production()").count(), 1);
}
