//! `agent.disable`.

use super::support::{BUILDER_HOME, BUILDER_SYSUSERS, Machine};
use serde_json::json;

#[test]
fn locks_and_expires_the_account_for_good() {
    let machine = Machine::with_builder();
    let request = r#"{"name":"builder","acknowledge":true}"#;
    let reply = machine.pkexec("agent.disable", request).done();
    assert_eq!(
        reply,
        json!({ "name": "builder", "account": "vwagent-builder", "uid": 989, "state": "disabled", "account_changed": false, "drop_ins_tampered": false })
    );
    assert_eq!(
        machine.calls().last().unwrap(),
        "usermod --lock --expiredate 1 vwagent-builder"
    );
    assert_eq!(machine.receipt()["agents"][0]["state"], "disabled");
    assert!(machine.exists(BUILDER_HOME) && machine.exists(BUILDER_SYSUSERS));
    assert_eq!(machine.pkexec("agent.disable", request).done(), reply);
    machine
        .sudo(&["agent.create", "--name", "builder"])
        .refused("exists");
}

#[test]
fn only_an_account_of_the_helper() {
    let machine = Machine::prepared();
    let passwd = machine.read("etc/passwd");
    machine.write(
        "etc/passwd",
        &format!("{passwd}vwagent-x:x:950:950::/home/x:/bin/bash\n"),
    );
    let calls = machine.calls();
    machine
        .sudo(&["agent.disable", "--name", "x", "--acknowledge"])
        .refused("not_installed");
    assert_eq!(machine.calls(), calls);
}

/// Removing access must work even after somebody edited a drop-in.
#[test]
fn an_edited_drop_in_is_reported_and_does_not_block_it() {
    let machine = Machine::with_builder();
    machine.write(BUILDER_SYSUSERS, "# edited\n");
    let reply = machine
        .sudo(&["agent.disable", "--name", "builder", "--acknowledge"])
        .done();
    assert_eq!(reply["drop_ins_tampered"], true);
    assert_eq!(machine.read(BUILDER_SYSUSERS), "# edited\n");
}

#[test]
fn a_failed_usermod_is_not_recorded_as_disabled() {
    let machine = Machine::with_builder();
    machine.fail("usermod", "exit 1");
    machine
        .sudo(&["agent.disable", "--name", "builder", "--acknowledge"])
        .refused("internal");
    assert_eq!(machine.receipt()["agents"][0]["state"], "active");
}
