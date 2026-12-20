//! `agent.disable`: lock and expire the account; its files stay.

use super::Outcome;
use super::standing::{Standing, foreign, gone, standing};
use crate::accounts::Account;
use crate::dropins::DropIns;
use crate::layout::{Layout, Tool};
use crate::names::account;
use crate::receipt::{AgentState, Receipt};
use crate::refusal::{Refusal, Result};
use crate::tools;
use serde_json::json;

/// Taking access away must not be blocked by an edited drop-in, home, shell or
/// description, so those are reported instead of refused.
pub fn run(layout: &Layout, mut receipt: Receipt, name: &str) -> Result<Outcome> {
    let none = || {
        Refusal::NotInstalled.because(format!(
            "{} is not an agent account of the helper",
            account(name)
        ))
    };
    let agent = receipt.agent(name).ok_or_else(none)?;
    let (found, changed) = match standing(layout, &receipt, agent)? {
        Standing::Own { account, changed } => (account, changed),
        Standing::Foreign(found) => return Err(foreign(layout, agent, &found)),
        Standing::Gone if agent.state == AgentState::Pending => return Err(none()),
        Standing::Gone => return Err(gone(agent)),
    };
    let intact = DropIns::agent(name).verify(layout, &agent.drop_ins).is_ok();
    lock(layout, &mut receipt, name, &found)?;
    Ok(Outcome::done(json!({
        "name": name,
        "account": found.name,
        "uid": found.uid,
        "state": "disabled",
        "account_changed": changed,
        "drop_ins_tampered": !intact,
    })))
}

/// Lock and expire `found`, the helper's own account of the agent, and record it.
pub fn lock(layout: &Layout, receipt: &mut Receipt, name: &str, found: &Account) -> Result<()> {
    tools::must(
        layout,
        Tool::Usermod,
        &["--lock", "--expiredate", "1", &found.name],
    )?;
    if let Some(agent) = receipt.agent_mut(name) {
        agent.state = AgentState::Disabled;
        agent.uid = Some(found.uid);
        agent.gid = Some(found.gid);
    }
    receipt.write(layout)
}
