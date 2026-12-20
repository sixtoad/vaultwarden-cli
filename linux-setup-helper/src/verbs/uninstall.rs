//! `uninstall` (CLI only, §6.4): the drop-ins, the socket directory and the membership the
//! helper added go; agent accounts and homes only with `--remove-agent-accounts`.

use super::{Outcome, membership, removal};
use crate::dropins::DropIns;
use crate::files;
use crate::layout::{HOMES_DIR, Layout, RECEIPT, RUN_DIR, STATE_DIR, operator_run_dir, socket_dir};
use crate::names::{GROUP, account};
use crate::receipt::{Receipt, State};
use crate::refusal::Result;
use serde_json::json;

pub fn run(layout: &Layout, mut receipt: Receipt, remove_accounts: bool) -> Result<Outcome> {
    // Before any change: an edited drop-in is somebody's, and leaving an agent's
    // behind would make systemd-sysusers create its account again at the next boot.
    receipt.verify_drop_ins(layout)?;
    receipt.state = State::Uninstalled;
    receipt.write(layout)?;
    let uid = receipt.operator.uid;
    DropIns::operator(uid).remove(layout, &receipt.drop_ins)?;
    for agent in &receipt.agents {
        DropIns::agent(&agent.name).remove(layout, &agent.drop_ins)?;
    }
    let socket_directory_removed = remove_run_directories(layout, uid)?;
    let membership = match membership::undo(layout, &receipt) {
        Ok(what) => {
            receipt.membership_added = false;
            receipt.write(layout)?;
            what
        }
        Err(error) => format!(
            "kept: {}; sudo gpasswd --delete {} {GROUP}, then run this again",
            error.message, receipt.operator.name
        ),
    };

    let mut removed = Vec::new();
    let mut kept = Vec::new();
    // The newest first: it may have the UID of an older one that somebody deleted.
    for agent in receipt.agents.clone().into_iter().rev() {
        let account = account(&agent.name);
        if let Err(error) = removal::clear(layout, &mut receipt, &agent, remove_accounts) {
            kept.push(json!({ "account": account, "reason": error.message }));
            continue;
        }
        removed.push(account);
        receipt.agents.retain(|other| other.name != agent.name);
        receipt.write(layout)?;
    }
    let receipt_removed = receipt.agents.is_empty() && !receipt.membership_added;
    if receipt_removed {
        files::remove(layout, RECEIPT)?;
        // Not empty when something else lives there; then it stays.
        if files::remove_empty_directory(layout, HOMES_DIR)? {
            files::remove_empty_directory(layout, STATE_DIR)?;
        }
    }
    Ok(Outcome {
        complete: !receipt.membership_added && (receipt_removed || !remove_accounts),
        result: json!({
            "removed_accounts": removed,
            "kept_accounts": kept,
            "receipt": if receipt_removed { "removed" } else { "kept" },
            "socket_directory": if socket_directory_removed { "removed" } else { "in_use" },
            "operator_membership": membership,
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
