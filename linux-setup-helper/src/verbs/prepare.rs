//! `agents.prepare`: the operator joins `vwagents` and the socket directory exists.

use super::standing::exact;
use super::{Outcome, membership};
use crate::accounts;
use crate::dropins::{self, DropIns};
use crate::files;
use crate::host;
use crate::layout::{Layout, RUN_DIR, operator_run_dir};
use crate::names::GROUP;
use crate::operator::Operator;
use crate::receipt::{AgentState, Receipt, State};
use crate::refusal::{Refusal, Result};
use serde_json::json;

pub fn run(layout: &Layout, operator: &Operator, receipt: Option<Receipt>) -> Result<Outcome> {
    let mut receipt = if let Some(receipt) = receipt {
        // The same UID under another name is the same person, renamed.
        if receipt.operator.uid != operator.uid {
            receipt.require_operator(operator)?;
        }
        receipt.verify_drop_ins(layout)?;
        receipt
    } else {
        let left = dropins::without_receipt(layout);
        if !left.is_empty() {
            return Err(Refusal::Exists.because(dropins::lost_receipt(&left)));
        }
        DropIns::operator(operator.uid).require_absent(layout)?;
        Receipt::new(operator.clone())
    };
    let group = package_group(layout)?;
    if receipt.operator.name != operator.name {
        let old = std::mem::replace(&mut receipt.operator, operator.clone()).name;
        if receipt.membership_added && group.members.contains(&old) {
            membership::remove(layout, &old)?;
        }
    }
    let joins = membership::missing(layout, operator)?;
    let drop_ins = DropIns::operator(operator.uid);
    receipt.state = State::Preparing;
    receipt.membership_added |= joins;
    receipt.drop_ins = drop_ins.replacing(&receipt.drop_ins);
    receipt.write(layout)?;
    drop_ins.write(layout)?;
    if joins {
        membership::add(layout, operator)?;
    }
    drop_ins.apply_directories(layout)?;
    check_socket_directory(layout, operator.uid, group.gid)?;
    restore_agents(layout, &mut receipt)?;
    receipt.state = State::Ready;
    receipt.drop_ins = drop_ins.recorded();
    receipt.write(layout)?;
    let session = host::user_manager_has_group(layout, operator.uid, group.gid);
    Ok(Outcome::done(json!({
        "operator": operator,
        "group": { "name": GROUP, "gid": group.gid },
        "socket_directory": receipt.socket_directory,
        "relogin_required": session != Some(true),
    })))
}

/// `uninstall` without account removal took the drop-ins of the agents it kept. Those of an
/// active agent come back; a disabled one needs none, and one whose account is gone or
/// changed must not be made again.
fn restore_agents(layout: &Layout, receipt: &mut Receipt) -> Result<()> {
    for index in 0..receipt.agents.len() {
        let agent = &receipt.agents[index];
        let drop_ins = DropIns::agent(&agent.name);
        if agent.state != AgentState::Active
            || drop_ins.complete(layout, &agent.drop_ins)?
            || !matches!(exact(layout, receipt, agent), Ok(Some(_)))
        {
            continue;
        }
        receipt.agents[index].drop_ins = drop_ins.replacing(&receipt.agents[index].drop_ins);
        receipt.write(layout)?;
        drop_ins.write(layout)?;
        receipt.agents[index].drop_ins = drop_ins.recorded();
    }
    Ok(())
}

/// The package's own sysusers.d file makes the group; a drop-in naming a missing one
/// would create it as a side effect.
pub fn package_group(layout: &Layout) -> Result<accounts::Group> {
    accounts::group(layout, GROUP)?
        .filter(|group| group.gid != 0)
        .ok_or_else(|| {
            Refusal::NotInstalled.because(format!(
                "the group {GROUP} is missing: reinstall the vaultwarden-access package"
            ))
        })
}

pub fn check_socket_directory(layout: &Layout, uid: u32, gid: u32) -> Result<()> {
    let root = layout.trusted();
    for (path, owner, mode) in [
        (RUN_DIR.to_owned(), root, 0o755),
        (operator_run_dir(uid), root, 0o755),
        (crate::layout::socket_dir(uid), (uid, gid), 0o750),
    ] {
        let entry = files::entry(layout, &path)?;
        if !entry.is_some_and(|entry| {
            entry.directory && (entry.uid, entry.gid) == owner && entry.mode == mode
        }) {
            return Err(Refusal::Internal
                .because(format!("{path} does not have the expected owner and mode")));
        }
    }
    Ok(())
}
