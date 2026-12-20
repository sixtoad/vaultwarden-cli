//! `uninstall` (CLI only, §6.4): the drop-ins and the socket directory go; agent
//! accounts and homes only with `--remove-agent-accounts`.

use super::{Outcome, own_account};
use crate::accounts;
use crate::dropins::Pair;
use crate::files;
use crate::layout::{
    HOMES_DIR, Layout, RECEIPT, RUN_DIR, STATE_DIR, Tool, home, operator_run_dir, socket_dir,
};
use crate::names::{GROUP, account};
use crate::receipt::{Agent, AgentState, Receipt, State};
use crate::refusal::{Refusal, Result};
use crate::remove_tree::remove_tree;
use crate::tools;
use serde_json::json;

pub fn run(layout: &Layout, mut receipt: Receipt, remove_accounts: bool) -> Result<Outcome> {
    // Before any change: an edited drop-in is somebody's, and leaving an agent's
    // behind would make systemd-sysusers create its account again at the next boot.
    receipt.verify_drop_ins(layout)?;
    receipt.state = State::Uninstalled;
    receipt.write(layout)?;
    let operator = receipt.operator.clone();
    Pair::operator(&operator.name, operator.uid).remove(layout, &receipt.drop_ins)?;
    for agent in &receipt.agents {
        Pair::agent(&agent.name).remove(layout, &agent.drop_ins)?;
    }
    let socket_directory_removed = remove_run_directories(layout, operator.uid)?;

    let mut removed = Vec::new();
    let mut kept = Vec::new();
    for agent in receipt.agents.clone() {
        let account = account(&agent.name);
        let reason = if remove_accounts {
            remove_agent(layout, &agent)
                .err()
                .map(|error| error.message)
        } else if forgettable(layout, &agent)? {
            None
        } else {
            Some("kept: --remove-agent-accounts was not given".to_owned())
        };
        if let Some(reason) = reason {
            kept.push(json!({ "account": account, "reason": reason }));
            continue;
        }
        if remove_accounts {
            removed.push(account);
        }
        receipt.agents.retain(|other| other.name != agent.name);
        receipt.write(layout)?;
    }
    let receipt_removed = receipt.agents.is_empty();
    if receipt_removed {
        files::remove(layout, RECEIPT)?;
        // Not empty when something else lives there; then it stays.
        if files::remove_empty_directory(layout, HOMES_DIR)? {
            files::remove_empty_directory(layout, STATE_DIR)?;
        }
    }
    Ok(Outcome {
        complete: receipt_removed || !remove_accounts,
        result: json!({
            "removed_accounts": removed,
            "kept_accounts": kept,
            "receipt": if receipt_removed { "removed" } else { "kept" },
            "socket_directory": if socket_directory_removed { "removed" } else { "in_use" },
            "operator_membership": format!("kept: {} stays in {GROUP}", operator.name),
        }),
    })
}

/// They are on a tmpfs; a running provider's socket keeps them until the next boot.
fn remove_run_directories(layout: &Layout, uid: u32) -> Result<bool> {
    if !files::remove_empty_directory(layout, &socket_dir(uid))? {
        return Ok(false);
    }
    Ok(
        files::remove_empty_directory(layout, &operator_run_dir(uid))?
            && files::remove_empty_directory(layout, RUN_DIR)?,
    )
}

/// A creation that died before its account existed leaves nothing to record.
fn forgettable(layout: &Layout, agent: &Agent) -> Result<bool> {
    Ok(agent.state == AgentState::Pending
        && accounts::by_name(layout, &account(&agent.name))?.is_none())
}

/// Delete one recorded account whose name and UID still match, then its home. The home
/// goes second: `userdel` refuses while the account still has running programs.
fn remove_agent(layout: &Layout, agent: &Agent) -> Result<()> {
    let account = account(&agent.name);
    if forgettable(layout, agent)? {
        return Ok(());
    }
    let Some(uid) = agent.uid else {
        return Err(Refusal::Tampered.because(
            "its creation was never finished: run agents.prepare and agent.create again first",
        ));
    };
    if own_account(layout, agent)?.is_some() {
        let output = tools::run(layout, Tool::Userdel, &[&account])?;
        if output.code != Some(0) || accounts::by_name(layout, &account)?.is_some() {
            return Err(Refusal::Busy.because(format!(
                "userdel did not remove it ({}): {}",
                tools::exit(&output),
                output.stderr.trim()
            )));
        }
    }
    if let Some(other) = accounts::by_uid(layout, uid)? {
        return Err(Refusal::Tampered.because(format!(
            "its UID {uid} now belongs to {}; its home was not touched",
            other.name
        )));
    }
    remove_tree(layout, &home(&agent.name), uid)
}
