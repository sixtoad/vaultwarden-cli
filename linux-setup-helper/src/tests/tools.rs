//! Child processes: fixed, with no inherited environment, bounded in time and output.

use super::support::Machine;
use crate::layout::Tool;
use crate::tools::{run, run_within};
use std::time::{Duration, Instant};

#[test]
fn tools_are_absolute_and_get_no_environment() {
    for tool in [
        Tool::Sysusers,
        Tool::Tmpfiles,
        Tool::Usermod,
        Tool::Userdel,
        Tool::Getent,
    ] {
        assert!(tool.path().starts_with("/usr/bin/") || tool.path().starts_with("/usr/sbin/"));
    }
    // The test process has variables (PATH, CARGO_*); the fakes record what they see.
    assert!(std::env::vars_os().count() > 1);
    let machine = Machine::with_builder();
    assert_eq!(machine.read(".environment"), "");
}

#[test]
fn output_is_bounded() {
    let machine = Machine::new();
    machine.fail("getent", "yes 0123456789 | head -c 3000000; exit 0");
    let output = run(&machine.layout, Tool::Getent, &["passwd", "op"]).unwrap();
    assert_eq!((output.code, output.stdout.len()), (Some(0), 64 * 1024));
}

#[test]
fn a_tool_that_hangs_is_ended_with_its_children() {
    let machine = Machine::new();
    machine.fail(
        "usermod",
        "(sleep 60; echo late >\"$root/late\") & echo $! >\"$root/child\"; wait",
    );
    let start = Instant::now();
    let error = run_within(
        &machine.layout,
        Tool::Usermod,
        &[],
        Duration::from_millis(800),
    )
    .err()
    .unwrap();
    assert_eq!(error.refusal.name(), "internal");
    assert!(
        error.message.contains("did not finish"),
        "{}",
        error.message
    );
    assert!(start.elapsed() < Duration::from_secs(20));
    let child: i32 = machine.read("child").trim().parse().unwrap();
    let gone = (0..200).any(|_| {
        std::thread::sleep(Duration::from_millis(20));
        // SAFETY: signal 0 only asks whether the process exists.
        unsafe { libc::kill(child, 0) != 0 }
    });
    assert!(gone, "the hanging tool's child survived");
}

#[test]
fn a_failing_lookup_is_not_taken_for_a_missing_account() {
    let machine = Machine::prepared();
    let calls = machine.calls();
    machine.fail("getent", "exit 3");
    machine
        .sudo(&["agent.create", "--name", "builder"])
        .refused("internal");
    machine.fail("getent", "echo broken; exit 0");
    machine
        .sudo(&["agent.create", "--name", "builder"])
        .refused("internal");
    assert_eq!(machine.calls(), calls);
}
