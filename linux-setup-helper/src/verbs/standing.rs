//! What became of a recorded agent's account, and what to do when it is not the helper's
//! any more.

use crate::accounts::{self, Account};
use crate::files;
use crate::layout::{ATJOBS_DIR, Layout, NOLOGIN, home};
use crate::names::{account, gecos};
use crate::receipt::{Agent, AgentState, Receipt};
use crate::refusal::{Error, Refusal, Result};
use crate::schedules;

#[derive(Debug)]
pub enum Standing {
    /// No account has the name.
    Gone,
    /// The helper's. `changed`: somebody gave it another home, shell or description.
    Own { account: Account, changed: bool },
    /// The name belongs to an account the helper did not make.
    Foreign(Account),
}

/// A recorded UID and GID identify the account (§6.3): what else somebody changed must not
/// block taking access away. While the creation is pending there is neither, so there
/// everything the helper writes must match.
pub fn standing(layout: &Layout, receipt: &Receipt, agent: &Agent) -> Result<Standing> {
    let Some(found) = accounts::by_name(layout, &account(&agent.name))? else {
        return Ok(Standing::Gone);
    };
    let as_made = found.home == home(&agent.name)
        && found.shell == NOLOGIN
        && found.gecos == gecos(&agent.name);
    let own = if agent.state == AgentState::Pending {
        as_made && found.uid != 0 && found.gid != 0 && found.uid != receipt.operator.uid
    } else {
        (Some(found.uid), Some(found.gid)) == (agent.uid, agent.gid)
    };
    Ok(if own {
        Standing::Own {
            account: found,
            changed: !as_made,
        }
    } else {
        Standing::Foreign(found)
    })
}

/// The account, only if it is exactly as the helper made it; None when it is gone.
pub fn exact(layout: &Layout, receipt: &Receipt, agent: &Agent) -> Result<Option<Account>> {
    match standing(layout, receipt, agent)? {
        Standing::Gone => Ok(None),
        Standing::Own {
            account,
            changed: false,
        } => Ok(Some(account)),
        Standing::Own { account, .. } => Err(changed(&account, &agent.name)),
        Standing::Foreign(found) => Err(foreign(layout, agent, &found)),
    }
}

pub fn changed(account: &Account, agent: &str) -> Error {
    Refusal::Tampered.because(format!(
        "somebody changed the home, shell or description of {name}; restore them: sudo usermod \
         --home {} --shell {NOLOGIN} --comment '{}' {name}",
        home(agent),
        gecos(agent),
        name = account.name
    ))
}

/// An account of the helper's name with other IDs, e.g. one that systemd-sysusers made
/// again after somebody deleted the first. It is not provably the helper's.
pub fn foreign(layout: &Layout, agent: &Agent, found: &Account) -> Error {
    let home = home(&agent.name);
    let mut steps = vec![format!("sudo userdel {}", found.name)];
    if !matches!(files::entry(layout, &home), Ok(None)) {
        steps.push(format!("sudo rm -rf --one-file-system {home}"));
    }
    // userdel leaves what is scheduled, and a new account would run it.
    let scheduled = schedules::named(layout, &found.name).unwrap_or_default();
    steps.extend(scheduled.iter().map(|path| format!("sudo rm {path}")));
    if schedules::has_jobs(layout, found.uid).unwrap_or_default() {
        steps.push(format!(
            "sudo find {ATJOBS_DIR} -type f -user {} -delete",
            found.uid
        ));
    }
    Refusal::Tampered.because(format!(
        "{name} (UID {}, GID {}) is not the account the helper created ({}). Lock it with sudo \
         usermod --lock --expiredate 1 {name}. To clear the record, look at what it has, delete \
         it yourself ({}), then run uninstall --confirm",
        found.uid,
        found.gid,
        match (agent.uid, agent.gid) {
            (Some(uid), Some(gid)) => format!("UID {uid}, GID {gid}"),
            _ => "its creation never finished".to_owned(),
        },
        steps.join(" and "),
        name = found.name,
    ))
}

/// The account somebody deleted: its UID may be given to anybody.
pub fn gone(agent: &Agent) -> Error {
    Refusal::Tampered.because(format!(
        "the account {} the helper created is gone, and its UID may be given to another one. \
         Clear its record: remove {} if it is there, then run uninstall --confirm and \
         agents.prepare",
        account(&agent.name),
        home(&agent.name)
    ))
}
