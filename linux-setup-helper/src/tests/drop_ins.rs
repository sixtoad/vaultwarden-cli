//! The drop-ins, byte for byte, and the receipt's record of them.

use super::support::{BUILDER_SYSUSERS, BUILDER_TMPFILES, Machine, OPERATOR_TMPFILES, RECEIPT};
use crate::dropins::sha256;
use serde_json::json;

const HEADER: &str =
    "# Written by vw-setup-helper; do not edit (docs/design/linux-setup-helper.md).\n";

#[test]
fn contents_byte_for_byte() {
    let machine = Machine::with_builder();
    for (path, lines) in [
        (
            OPERATOR_TMPFILES,
            "d /run/vaultwarden-access 0755 root root -\n\
             d /run/vaultwarden-access/1000 0755 root root -\n\
             d /run/vaultwarden-access/1000/agents 0750 1000 vwagents -\n",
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
    // Nothing at boot may make, or look up, the operator's account (§6.3).
    let files = std::fs::read_dir(machine.path("etc/sysusers.d")).unwrap();
    assert_eq!(files.count(), 1);
}

#[test]
fn the_receipt_records_what_was_made() {
    let machine = Machine::with_builder();
    let drop_ins = |paths: &[&str]| {
        json!(
            paths
                .iter()
                .map(|path| json!({
                    "path": format!("/{path}"),
                    "sha256": sha256(machine.read(path).as_bytes()),
                }))
                .collect::<Vec<_>>()
        )
    };
    assert_eq!(
        machine.receipt(),
        json!({
            "schema": "linux-setup/1",
            "helper_version": crate::VERSION,
            "state": "ready",
            "operator": { "uid": 1000, "name": "op" },
            "group": "vwagents",
            "membership_added": true,
            "socket_directory": "/run/vaultwarden-access/1000/agents",
            "drop_ins": drop_ins(&[OPERATOR_TMPFILES]),
            "agents": [{
                "name": "builder",
                "state": "active",
                "uid": 989,
                "gid": 989,
                "drop_ins": drop_ins(&[BUILDER_SYSUSERS, BUILDER_TMPFILES]),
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
    for path in [OPERATOR_TMPFILES, BUILDER_SYSUSERS, BUILDER_TMPFILES] {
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
            let reply = machine.sudo(arguments);
            reply.refused("tampered");
            // The message names the step that then works.
            assert!(
                reply.stderr.contains(&format!("sudo rm /{path}")),
                "{}",
                reply.stderr
            );
        }
        assert_eq!(machine.tree(), before, "{path}");
        std::fs::remove_file(machine.path(path)).unwrap();
        machine
            .sudo(&["uninstall", "--confirm", "--remove-agent-accounts"])
            .done();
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
            "/etc/tmpfiles.d/vaultwarden-access-operator.conf",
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

/// A release that renders a drop-in differently replaces it. The receipt is written first,
/// so a run that dies before the file is replaced leaves the old one.
#[test]
fn a_drop_in_of_another_release_survives_an_interrupted_replacement() {
    let machine = Machine::with_builder();
    let old = "# an older release\n";
    for path in [OPERATOR_TMPFILES, BUILDER_TMPFILES] {
        let hash = sha256(machine.read(path).as_bytes());
        machine.edit(RECEIPT, &hash, &sha256(old.as_bytes()));
        machine.write(path, old);
    }
    let create = ["agent.create", "--name", "builder"];
    machine.fail("systemd-tmpfiles", "exit 1");
    for (path, arguments) in [
        (OPERATOR_TMPFILES, &["agents.prepare"][..]),
        (BUILDER_TMPFILES, &create),
    ] {
        machine.sudo(arguments).refused("internal");
        machine.write(path, old);
        // Twice, and for the other verbs too, it is still known.
        machine.sudo(arguments).refused("internal");
        machine.write(path, old);
        machine.repair("systemd-tmpfiles");
        machine.sudo(arguments).done();
        assert_ne!(machine.read(path), old);
        machine.fail("systemd-tmpfiles", "exit 1");
    }
    machine.repair("systemd-tmpfiles");
    assert!(!machine.read(RECEIPT).contains("previous"));
    machine.write(OPERATOR_TMPFILES, old);
    machine.sudo(&["agents.prepare"]).refused("tampered");
}

/// Somebody deleted the receipt: every verb that needs it names what is left.
#[test]
fn a_lost_receipt_names_the_drop_ins_that_are_left() {
    let machine = Machine::with_builder();
    std::fs::remove_file(machine.path(RECEIPT)).unwrap();
    machine.write("etc/tmpfiles.d/vaultwarden-access-mine.conf", "");
    for (arguments, class) in [
        (&["agents.prepare"][..], "exists"),
        (&["agent.create", "--name", "x"], "not_installed"),
        (&["uninstall", "--confirm"], "not_installed"),
    ] {
        let reply = machine.sudo(arguments);
        reply.refused(class);
        for path in [OPERATOR_TMPFILES, BUILDER_SYSUSERS, BUILDER_TMPFILES] {
            assert!(
                reply.stderr.contains(&format!("/{path}")),
                "{}",
                reply.stderr
            );
        }
        assert!(!reply.stderr.contains("mine.conf"), "{}", reply.stderr);
    }
    assert!(
        machine.status().json()["problems"][0]
            .as_str()
            .unwrap()
            .contains(BUILDER_SYSUSERS)
    );
}
