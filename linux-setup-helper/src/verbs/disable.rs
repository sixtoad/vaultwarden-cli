//! `agent.disable`: lock and expire the account; its files stay.

use super::{Outcome, own_account};
use crate::dropins::Pair;
use crate::layout::{Layout, Tool};
use crate::names::account;
use crate::receipt::{AgentState, Receipt};
use crate::refusal::{Refusal, Result};
use crate::tools;
use serde_json::json;

/// Taking access away must not be blocked by an edited drop-in, so that is reported
/// instead of refused. The account itself must be the one the helper made.
pub fn run(layout: &Layout, mut receipt: Receipt, name: &str) -> Result<Outcome> {
    let account = account(name);
    let agent = receipt
        .agent(name)
        .filter(|agent| agent.state != AgentState::Pending)
        .ok_or_else(|| {
            Refusal::NotInstalled
                .because(format!("{account} is not an agent account of the helper"))
        })?;
    let found = own_account(layout, agent)?.ok_or_else(|| {
        Refusal::Tampered.because(format!("the account {account} the helper created is gone"))
    })?;
    let intact = Pair::agent(name).verify(layout, &agent.drop_ins).is_ok();
    tools::must(
        layout,
        Tool::Usermod,
        &["--lock", "--expiredate", "1", &account],
    )?;
    if let Some(agent) = receipt.agent_mut(name) {
        agent.state = AgentState::Disabled;
    }
    receipt.write(layout)?;
    Ok(Outcome::done(json!({
        "name": name,
        "account": account,
        "uid": found.uid,
        "state": "disabled",
        "drop_ins_tampered": !intact,
    })))
}
