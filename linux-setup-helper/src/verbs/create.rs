//! `agent.create`: one locked, no-login account with a private home.

use super::{Outcome, own_account, prepare};
use crate::accounts::{self, Account};
use crate::dropins::Pair;
use crate::files;
use crate::layout::{Layout, Tool, home};
use crate::names::{GROUP, account};
use crate::receipt::{Agent, AgentState, MAX_AGENTS, Receipt, State};
use crate::refusal::{Refusal, Result};
use crate::tools;
use serde_json::json;

pub fn run(layout: &Layout, mut receipt: Receipt, name: &str) -> Result<Outcome> {
    if receipt.state != State::Ready {
        return Err(super::not_prepared());
    }
    receipt.verify_drop_ins(layout)?;
    let pair = Pair::agent(name);
    match receipt.agent(name) {
        Some(agent) if agent.state == AgentState::Disabled => {
            return Err(Refusal::Exists.because(format!(
                "{} is disabled; no verb enables it again",
                account(name)
            )));
        }
        Some(agent) => {
            // Ours already: nothing but its own account may stand there. A recorded
            // account that vanished would come back with another UID, so it is refused.
            if own_account(layout, agent)?.is_none() && agent.state == AgentState::Active {
                return Err(Refusal::Tampered.because(format!(
                    "the account {} the helper created is gone; clear its record with \
                     uninstall --remove-agent-accounts",
                    account(name)
                )));
            }
        }
        None => {
            require_free(layout, &pair, name)?;
            if receipt.agents.len() >= MAX_AGENTS {
                return Err(
                    Refusal::InvalidRequest.because(format!("at most {MAX_AGENTS} agent accounts"))
                );
            }
            receipt.agents.push(Agent {
                name: name.to_owned(),
                state: AgentState::Pending,
                uid: None,
                gid: None,
                drop_ins: Vec::new(),
            });
        }
    }
    let group = prepare::package_group(layout)?;
    set(&mut receipt, name, |agent| agent.drop_ins = pair.recorded())?;
    receipt.write(layout)?;
    pair.write(layout)?;
    tools::must(layout, Tool::Sysusers, &[&layout.text(&pair.sysusers.path)])?;
    let made = verify_account(layout, &receipt, name)?;
    tools::must(
        layout,
        Tool::Tmpfiles,
        &["--create", &layout.text(&pair.tmpfiles.path)],
    )?;
    check_home(layout, name, &made)?;
    set(&mut receipt, name, |agent| {
        agent.state = AgentState::Active;
        agent.uid = Some(made.uid);
        agent.gid = Some(made.gid);
    })?;
    receipt.write(layout)?;
    Ok(Outcome::done(json!({
        "name": name,
        "account": made.name,
        "uid": made.uid,
        "gid": made.gid,
        "agents_gid": group.gid,
        "home": made.home,
    })))
}

fn set(receipt: &mut Receipt, name: &str, change: impl FnOnce(&mut Agent)) -> Result<()> {
    receipt
        .agent_mut(name)
        .map(change)
        .ok_or_else(|| Refusal::Internal.because(format!("{name} is not in the receipt")))
}

/// systemd-sysusers would adopt an existing user, or an existing group as the new
/// user's primary group, and systemd-tmpfiles an existing directory.
fn require_free(layout: &Layout, pair: &Pair, name: &str) -> Result<()> {
    let account = account(name);
    let taken = if accounts::by_name(layout, &account)?.is_some() {
        Some(format!("the account {account}"))
    } else if accounts::group(layout, &account)?.is_some() {
        Some(format!("the group {account}"))
    } else if files::entry(layout, &home(name))?.is_some() {
        Some(home(name))
    } else {
        None
    };
    if let Some(taken) = taken {
        return Err(Refusal::Exists.because(format!("{taken} exists and is not the helper's")));
    }
    pair.require_absent(layout)
}

fn verify_account(layout: &Layout, receipt: &Receipt, name: &str) -> Result<Account> {
    let account = account(name);
    let wrong = |what: &str| Refusal::Internal.because(format!("{account} {what}"));
    let agent = receipt
        .agent(name)
        .ok_or_else(|| wrong("is not in the receipt"))?;
    let made = own_account(layout, agent)?.ok_or_else(|| wrong("was not created"))?;
    if made.uid == receipt.operator.uid {
        return Err(wrong("has the operator's UID"));
    }
    if accounts::by_uid(layout, made.uid)?.is_none_or(|other| other.name != account) {
        return Err(wrong("shares its UID with another account"));
    }
    if accounts::group(layout, &account)?.is_none_or(|group| group.gid != made.gid) {
        return Err(wrong("does not have its own primary group"));
    }
    if !prepare::package_group(layout)?.members.contains(&account) {
        return Err(wrong(&format!("is not a member of {GROUP}")));
    }
    Ok(made)
}

fn check_home(layout: &Layout, name: &str, made: &Account) -> Result<()> {
    let entry = files::entry(layout, &home(name))?;
    if entry.is_some_and(|entry| {
        entry.directory && (entry.uid, entry.gid) == (made.uid, made.gid) && entry.mode == 0o700
    }) {
        return Ok(());
    }
    Err(Refusal::Internal.because(format!(
        "{} does not have the expected owner and mode",
        home(name)
    )))
}
