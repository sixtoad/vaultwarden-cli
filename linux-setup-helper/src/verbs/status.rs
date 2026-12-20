//! `status`: what is installed, for anyone who asks. It changes nothing, needs no right
//! and never runs provider code: the host report is `vaultwarden-accessd --check-host`,
//! which the companion runs itself.

use super::prepare;
use super::standing::{Standing, changed, foreign, gone, standing};
use crate::accounts;
use crate::dropins::{self, DropIns};
use crate::files;
use crate::host;
use crate::layout::{Layout, home};
use crate::names::{GROUP, account};
use crate::receipt::{Agent, AgentState, Receipt, State};
use crate::refusal::{Refusal, Result};
use crate::verb::Verb;
use serde_json::{Value, json};

pub const PROTOCOL_VERSION: u32 = 1;

pub struct Status {
    pub report: Value,
    /// Set up, and nothing is wrong: exit 0, else 1.
    pub healthy: bool,
}

pub fn status(layout: &Layout, caller: Option<u32>) -> Status {
    let mut report = json!({
        "schema": "vw-setup-helper.status/1",
        "protocol_version": PROTOCOL_VERSION,
        "helper_version": crate::VERSION,
        "installed_versions": host::installed_versions(layout),
        "implemented_verbs": Verb::ALL.map(Verb::name),
        "operator_is_caller": false,
        "agents": [],
    });
    let receipt = match Receipt::read(layout) {
        Ok(Some(receipt)) => receipt,
        Ok(None) => {
            report["receipt"] = json!("absent");
            let left = dropins::without_receipt(layout);
            report["problems"] = if left.is_empty() {
                json!([])
            } else {
                json!([dropins::lost_receipt(&left)])
            };
            return Status {
                report,
                healthy: false,
            };
        }
        Err(error) => {
            report["receipt"] = json!(match error.refusal {
                Refusal::HelperTooOld => "unsupported",
                _ => "unreadable",
            });
            report["problems"] = json!([error.message]);
            return Status {
                report,
                healthy: false,
            };
        }
    };
    let mut problems = Vec::new();
    let uid = receipt.operator.uid;
    report["receipt"] = json!("present");
    report["state"] = json!(receipt.state);
    report["operator"] = json!(receipt.operator);
    report["operator_is_caller"] = json!(caller == Some(uid));

    let group = note(accounts::group(layout, GROUP), &mut problems).flatten();
    let member = group
        .as_ref()
        .is_some_and(|group| group.members.contains(&receipt.operator.name));
    let session = group
        .as_ref()
        .and_then(|group| host::user_manager_has_group(layout, uid, group.gid));
    report["group"] = json!({
        "name": GROUP,
        "gid": group.as_ref().map(|group| group.gid),
        "operator_is_member": member,
        "operator_session_has_group": session,
    });
    report["relogin_required"] = json!(member && session != Some(true));
    let directory = group
        .as_ref()
        .is_some_and(|group| prepare::check_socket_directory(layout, uid, group.gid).is_ok());
    report["socket_directory"] = json!({ "path": receipt.socket_directory, "ready": directory });
    if receipt.state == State::Ready {
        if !member {
            problems.push(format!(
                "{} is not a member of {GROUP}: run agents.prepare again",
                receipt.operator.name
            ));
        }
        if !directory {
            problems.push(
                "the agent socket directory is missing or wrong: run agents.prepare again"
                    .to_owned(),
            );
        }
        let made = DropIns::operator(uid);
        drop_ins(layout, &made, &receipt.drop_ins, &mut problems);
    }

    let agents: Vec<_> = receipt
        .agents
        .iter()
        .map(|agent| agent_report(layout, &receipt, agent, &mut problems))
        .collect();
    report["agents"] = json!(agents);
    let healthy = receipt.state == State::Ready && problems.is_empty();
    report["problems"] = json!(problems);
    Status { report, healthy }
}

fn agent_report(
    layout: &Layout,
    receipt: &Receipt,
    agent: &Agent,
    problems: &mut Vec<String>,
) -> Value {
    let account = account(&agent.name);
    let found = note(standing(layout, receipt, agent), problems);
    let present = matches!(found, Some(Standing::Own { .. }));
    let home_present = files::entry(layout, &home(&agent.name))
        .is_ok_and(|entry| entry.is_some_and(|entry| entry.directory));
    if agent.state == AgentState::Pending {
        problems.push(format!(
            "{account} was not finished: run agent.create again"
        ));
    }
    let disabled = agent.state == AgentState::Disabled;
    match found {
        Some(Standing::Foreign(found)) => {
            problems.push(foreign(layout, agent, &found).message);
        }
        Some(Standing::Gone) if agent.state != AgentState::Pending => {
            problems.push(gone(agent).message);
        }
        Some(Standing::Own {
            account,
            changed: true,
        }) if !disabled => problems.push(changed(&account, &agent.name).message),
        _ => {}
    }
    if receipt.state == State::Ready {
        let made = DropIns::agent(&agent.name);
        if disabled {
            // Nothing needs them any more; an edited one is still somebody's change.
            note(made.verify(layout, &agent.drop_ins), problems);
        } else {
            drop_ins(layout, &made, &agent.drop_ins, problems);
        }
    }
    json!({
        "name": agent.name,
        "account": account,
        "state": agent.state,
        "uid": agent.uid,
        "gid": agent.gid,
        "account_present": present,
        "home_present": home_present,
    })
}

fn drop_ins(
    layout: &Layout,
    made: &DropIns,
    recorded: &[crate::dropins::Recorded],
    problems: &mut Vec<String>,
) {
    if note(made.complete(layout, recorded), problems) == Some(false) {
        let paths: Vec<_> = made.files().map(|file| file.path.as_str()).collect();
        problems.push(format!(
            "{} is missing: run agents.prepare again",
            paths.join(" or ")
        ));
    }
}

fn note<T>(result: Result<T>, problems: &mut Vec<String>) -> Option<T> {
    result.map_err(|error| problems.push(error.message)).ok()
}
