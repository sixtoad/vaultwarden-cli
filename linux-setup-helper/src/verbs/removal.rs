//! Clearing one agent: the account is locked, its home goes, then the account, then its
//! group. The account goes last so that its UID stays taken, and its record usable, until
//! nothing is left that belongs to it. Repeating goes on wherever a run stopped.

use super::disable;
use super::standing::{Standing, foreign, standing};
use crate::accounts;
use crate::files;
use crate::host;
use crate::layout::{Layout, Tool, home};
use crate::names::account;
use crate::receipt::{Agent, Receipt};
use crate::refusal::{Error, Refusal, Result};
use crate::remove_tree::{MAX_ENTRIES, remove_tree};
use crate::tools;

/// `Ok`: nothing of the agent is left, its record can go. With `delete` false, nothing but
/// an already cleared agent is. The message of a refusal names what to do.
pub fn clear(layout: &Layout, receipt: &mut Receipt, agent: &Agent, delete: bool) -> Result<()> {
    let home = home(&agent.name);
    let has_home = files::entry(layout, &home)?.is_some();
    let kept = || Refusal::Exists.because("kept: --remove-agent-accounts was not given");
    match standing(layout, receipt, agent)? {
        Standing::Foreign(found) => Err(foreign(layout, agent, &found)),
        Standing::Own { .. } if !delete => Err(kept()),
        Standing::Own { account, .. } => {
            disable::lock(layout, receipt, &agent.name, &account)?;
            remove_home(layout, &home, account.uid)?;
            delete_account(layout, &account.name)?;
            delete_group(layout, &account.name, Some(account.gid))
        }
        Standing::Gone => {
            if has_home {
                let uid = owner_of_the_home(layout, agent, &home)?;
                if !delete {
                    return Err(kept());
                }
                remove_home(layout, &home, uid)?;
            }
            delete_group(layout, &account(&agent.name), agent.gid)
        }
    }
}

/// The recorded UID, if the home of a deleted account is still provably the agent's.
fn owner_of_the_home(layout: &Layout, agent: &Agent, home: &str) -> Result<u32> {
    let uid = agent.uid.ok_or_else(|| {
        by_hand(
            home,
            "its account is gone and its creation never finished, so nothing shows whose it is",
        )
    })?;
    if let Some(other) = accounts::by_uid(layout, uid)? {
        return Err(by_hand(
            home,
            &format!(
                "its account is gone and its UID {uid} now belongs to {}",
                other.name
            ),
        ));
    }
    Ok(uid)
}

fn by_hand(home: &str, why: &str) -> Error {
    Refusal::Tampered.because(format!(
        "{home} was not touched: {why}. Look at it, remove it yourself (sudo rm -rf \
         --one-file-system {home}) and run this again"
    ))
}

fn remove_home(layout: &Layout, home: &str, uid: u32) -> Result<()> {
    let running = host::processes_of(layout, uid)?;
    if !running.is_empty() {
        let list: Vec<_> = running.iter().take(10).map(u32::to_string).collect();
        return Err(Refusal::Busy.because(format!(
            "UID {uid} still has {} running program(s) (PID {}): end them and run this again. \
             The account is locked and nothing was deleted",
            running.len(),
            list.join(", ")
        )));
    }
    remove_tree(layout, home, uid, MAX_ENTRIES).map_err(|error| match error.refusal {
        Refusal::Tampered => by_hand(home, &error.message),
        _ => error,
    })
}

fn delete_account(layout: &Layout, account: &str) -> Result<()> {
    let output = tools::run(layout, Tool::Userdel, &[account])?;
    if output.code == Some(0) && accounts::by_name(layout, account)?.is_none() {
        return Ok(());
    }
    Err(Refusal::Busy.because(format!(
        "its home is gone, but userdel did not remove the account ({}): {}. It stays locked; run \
         this again, or sudo userdel {account} first",
        tools::exit(&output),
        output.stderr.trim()
    )))
}

/// userdel removes the group only if login.defs says so and nobody else is in it.
fn delete_group(layout: &Layout, name: &str, gid: Option<u32>) -> Result<()> {
    let Some(group) = accounts::group(layout, name)? else {
        return Ok(());
    };
    let Some(gid) = gid else {
        return Err(Refusal::Tampered.because(format!(
            "the group {name} (GID {}) is there without its account, whose creation never \
             finished: sudo groupdel {name}, then run this again",
            group.gid
        )));
    };
    if group.gid != gid {
        // Not the recorded one, and no account or home of the agent.
        return Ok(());
    }
    tools::must(layout, Tool::Groupdel, &[name])
}
