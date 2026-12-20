//! The drop-ins, byte for byte, and the receipt's record of them.

use super::support::{
    BUILDER_SYSUSERS, BUILDER_TMPFILES, Machine, OPERATOR_SYSUSERS, OPERATOR_TMPFILES, RECEIPT,
};
use crate::dropins::sha256;
use serde_json::json;

const HEADER: &str =
    "# Written by vw-setup-helper; do not edit (docs/design/linux-setup-helper.md).\n";

#[test]
fn contents_byte_for_byte() {
    let machine = Machine::with_builder();
    for (path, lines) in [
        (OPERATOR_SYSUSERS, "m op vwagents\n"),
        (
            OPERATOR_TMPFILES,
            "d /run/vaultwarden-access 0755 root root -\n\
             d /run/vaultwarden-access/1000 0755 root root -\n\
             d /run/vaultwarden-access/1000/agents 0750 op vwagents -\n",
        ),
        (
            BUILDER_SYSUSERS,
            "u vwagent-builder - \"Vaultwarden Access agent builder\" /var/lib/vaultwarden-access/agents/builder /usr/sbin/nologin\n\
             m vwagent-builder vwagents\n",
        ),
        (
            BUILDER_TMPFILES,
            "d /var/lib/vaultwarden-access/agents/builder 0700 vwagent-builder vwagent-builder -\n",
        ),
    ] {
        assert_eq!(machine.read(path), format!("{HEADER}{lines}"), "{path}");
        assert_eq!(machine.mode(path), 0o644, "{path}");
    }
}

#[test]
fn the_receipt_records_what_was_made() {
    let machine = Machine::with_builder();
    let drop_ins = |paths: [&str; 2]| {
        json!(paths.map(|path| json!({
            "path": format!("/{path}"),
            "sha256": sha256(machine.read(path).as_bytes()),
        })))
    };
    assert_eq!(
        machine.receipt(),
        json!({
            "schema": "linux-setup/1",
            "helper_version": crate::VERSION,
            "state": "ready",
            "operator": { "uid": 1000, "name": "op" },
            "group": "vwagents",
            "socket_directory": "/run/vaultwarden-access/1000/agents",
            "drop_ins": drop_ins([OPERATOR_SYSUSERS, OPERATOR_TMPFILES]),
            "agents": [{
                "name": "builder",
                "state": "active",
                "uid": 989,
                "gid": 989,
                "drop_ins": drop_ins([BUILDER_SYSUSERS, BUILDER_TMPFILES]),
            }],
        })
    );
    assert_eq!(machine.mode(RECEIPT), 0o644);
}

#[test]
fn sha256_is_the_standard_one() {
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// §6.4: an edited drop-in is refused by every verb that would write or remove one.
#[test]
fn an_edited_drop_in_is_tampered_and_left_alone() {
    for path in [
        OPERATOR_SYSUSERS,
        OPERATOR_TMPFILES,
        BUILDER_SYSUSERS,
        BUILDER_TMPFILES,
    ] {
        let machine = Machine::with_builder();
        let edited = format!("{}m op sudo\n", machine.read(path));
        machine.write(path, &edited);
        let before = machine.tree();
        for arguments in [
            &["agents.prepare"][..],
            &["agent.create", "--name", "builder"],
            &["agent.create", "--name", "second"],
            &["uninstall", "--confirm"],
            &["uninstall", "--confirm", "--remove-agent-accounts"],
        ] {
            machine.sudo(arguments).refused("tampered");
        }
        assert_eq!(machine.tree(), before, "{path}");
    }
}

#[test]
fn a_receipt_that_names_another_target_is_refused() {
    let machine = Machine::with_builder();
    let good = machine.read(RECEIPT);
    let edit = |from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        machine.write(RECEIPT, &good.replacen(from, to, 1));
        machine.sudo(&["uninstall", "--confirm", "--remove-agent-accounts"])
    };
    for (from, to) in [
        (
            "/etc/sysusers.d/vaultwarden-access-operator.conf",
            "/etc/passwd",
        ),
        (
            "/etc/tmpfiles.d/vaultwarden-access-agent-builder.conf",
            "/etc/shadow",
        ),
        ("\"name\": \"builder\"", "\"name\": \"../../../home/op\""),
        ("\"name\": \"op\"", "\"name\": \"o%p\""),
        ("\"/run/vaultwarden-access/1000/agents\"", "\"/home/op\""),
        ("\"uid\": 989", "\"uid\": 0"),
        ("\"uid\": 989", "\"uid\": 1000"),
        ("\"uid\": 989", "\"uid\": null"),
        ("\"group\": \"vwagents\"", "\"group\": \"sudo\""),
        ("\"state\": \"ready\"", "\"state\": \"ready\", \"extra\": 1"),
        ("{", ""),
    ] {
        edit(from, to).refused("tampered");
    }
    edit("linux-setup/1", "linux-setup/2").refused("helper_too_old");
    assert!(
        machine.exists(BUILDER_SYSUSERS) && machine.read("etc/passwd").contains("vwagent-builder")
    );
}
