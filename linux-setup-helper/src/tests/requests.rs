//! The pkexec request: one JSON object, at most 16 KiB, the exact keys.

use super::support::{Machine, RECEIPT};
use crate::names::{valid_agent, valid_operator};
use crate::request::{MAX_BYTES, Request};
use crate::verb::Verb;

#[test]
fn only_the_exact_object_is_accepted() {
    let machine = Machine::prepared();
    let calls = machine.calls();
    for (verb, request) in [
        ("agents.prepare", ""),
        ("agents.prepare", "null"),
        ("agents.prepare", "[]"),
        ("agents.prepare", r#"{"operator":1001}"#),
        ("agents.prepare", "{} {}"),
        ("agent.create", "{}"),
        ("agent.create", r#"["builder"]"#),
        ("agent.create", r#"{"name":"builder","uid":0}"#),
        ("agent.create", r#"{"name":"builder","name":"other"}"#),
        ("agent.create", r#"{"Name":"builder"}"#),
        ("agent.create", r#"{"name":1}"#),
        ("agent.create", r#"{"name":"builder"}x"#),
        ("agent.create", "{\"name\":\"b\\u0000\"}"),
        ("agent.disable", r#"{"name":"builder"}"#),
        ("agent.disable", r#"{"name":"builder","acknowledge":false}"#),
        (
            "agent.disable",
            r#"{"name":"builder","acknowledge":"true"}"#,
        ),
        ("agent.disable", r#"["builder",true]"#),
    ] {
        let reply = machine.pkexec(verb, request);
        reply.refused("invalid_request");
        assert_eq!(
            reply.json(),
            serde_json::json!({"refusal": "invalid_request"}),
            "{request}"
        );
    }
    assert_eq!(machine.calls(), calls);
}

#[test]
fn a_request_is_at_most_16_kib() {
    let padded = |length: usize| {
        let object = r#"{"name":"builder"}"#;
        format!("{object}{}", " ".repeat(length - object.len()))
    };
    let limit = usize::try_from(MAX_BYTES).unwrap();
    let parse = |text: &str| Request::from_json(Verb::AgentCreate, text.as_bytes());
    assert!(parse(&padded(limit)).is_ok());
    assert!(
        parse(&padded(limit + 1))
            .unwrap_err()
            .message
            .contains("over 16384 bytes")
    );
    // It stops reading there: an endless input ends.
    assert!(Request::from_json(Verb::AgentCreate, std::io::repeat(b' ')).is_err());
}

#[test]
fn agent_names_cannot_inject_into_a_drop_in_or_path() {
    for name in ["a", "builder", "a-1", "abcdefghijklmnop"] {
        assert!(valid_agent(name), "{name}");
    }
    let machine = Machine::prepared();
    for name in [
        "",
        "A",
        "1a",
        "-a",
        "a_b",
        "a.b",
        "a b",
        "a%u",
        "a\nu root",
        "a/../..",
        "a:b",
        "a\"",
        "a\\",
        "abcdefghijklmnopq",
        "é",
    ] {
        assert!(!valid_agent(name), "{name:?}");
        let request = serde_json::json!({ "name": name }).to_string();
        machine
            .pkexec("agent.create", &request)
            .refused("invalid_request");
    }
    assert_eq!(machine.receipt()["agents"], serde_json::json!([]));
    for name in ["op", "First-Last_2", "_x"] {
        assert!(valid_operator(name), "{name}");
    }
}

#[test]
fn a_pkexec_refusal_carries_only_its_class() {
    let machine = Machine::new();
    let reply = machine.pkexec("agent.create", r#"{"name":"builder"}"#);
    reply.refused("not_installed");
    assert_eq!(reply.stdout, "{\"refusal\":\"not_installed\"}\n");
    // Under sudo stdout stays empty.
    assert_eq!(
        machine.sudo(&["agent.create", "--name", "builder"]).stdout,
        ""
    );
    assert!(!machine.exists(RECEIPT));
}
