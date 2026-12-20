//! `agents.prepare`: the operator joins `vwagents` and the socket directory exists.

use super::Outcome;
use crate::accounts;
use crate::dropins::Pair;
use crate::files;
use crate::host;
use crate::layout::{Layout, RUN_DIR, Tool, operator_run_dir};
use crate::names::GROUP;
use crate::operator::Operator;
use crate::receipt::{Receipt, State};
use crate::refusal::{Refusal, Result};
use crate::tools;
use serde_json::json;

pub fn run(layout: &Layout, operator: &Operator, receipt: Option<Receipt>) -> Result<Outcome> {
    let pair = Pair::operator(&operator.name, operator.uid);
    let mut receipt = if let Some(receipt) = receipt {
        receipt.verify_drop_ins(layout)?;
        receipt
    } else {
        pair.require_absent(layout)?;
        Receipt::new(operator.clone())
    };
    package_group(layout)?;
    receipt.state = State::Preparing;
    receipt.drop_ins = pair.recorded();
    receipt.write(layout)?;
    pair.write(layout)?;
    tools::must(layout, Tool::Sysusers, &[&layout.text(&pair.sysusers.path)])?;
    tools::must(
        layout,
        Tool::Tmpfiles,
        &["--create", &layout.text(&pair.tmpfiles.path)],
    )?;
    let group = package_group(layout)?;
    if !group.members.contains(&operator.name) {
        return Err(Refusal::Internal.because(format!(
            "{} did not become a member of {GROUP}",
            operator.name
        )));
    }
    check_socket_directory(layout, operator.uid, group.gid)?;
    receipt.state = State::Ready;
    receipt.write(layout)?;
    let session = host::user_manager_has_group(layout, operator.uid, group.gid);
    Ok(Outcome::done(json!({
        "operator": operator,
        "group": { "name": GROUP, "gid": group.gid },
        "socket_directory": receipt.socket_directory,
        "relogin_required": session != Some(true),
    })))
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
