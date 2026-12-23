//! The operator's membership in `vwagents`. It is added once, with gpasswd, and only a
//! membership the helper added is removed again. A sysusers.d `m` line would instead make
//! it again at every boot, and create the user when it is missing or cannot be resolved yet.
//! gpasswd rather than usermod: it can change nothing but this one group, and undoes
//! (`--delete`) exactly what it did (`--add`).

use super::prepare::package_group;
use crate::accounts;
use crate::layout::{Layout, Tool};
use crate::names::GROUP;
use crate::operator::Operator;
use crate::receipt::Receipt;
use crate::refusal::{Refusal, Result};
use crate::tools;

/// Whether `add` will have to change the group.
pub fn missing(layout: &Layout, operator: &Operator) -> Result<bool> {
    Ok(!package_group(layout)?.members.contains(&operator.name))
}

/// Add the operator; the receipt already says that the helper does.
pub fn add(layout: &Layout, operator: &Operator) -> Result<()> {
    tools::must(layout, Tool::Gpasswd, &["--add", &operator.name, GROUP])?;
    if missing(layout, operator)? {
        return Err(Refusal::Internal.because(format!(
            "{} did not become a member of {GROUP}",
            operator.name
        )));
    }
    Ok(())
}

/// Undo `add`; `Ok` says what became of it. Only under the recorded name, and not when
/// that name is another account now.
pub fn undo(layout: &Layout, receipt: &Receipt) -> Result<String> {
    if !receipt.membership_added {
        return Ok("not_added".to_owned());
    }
    let Operator { uid, name } = &receipt.operator;
    let is_member = |name: &str| {
        accounts::group(layout, GROUP)
            .map(|group| group.is_some_and(|group| group.members.iter().any(|m| m == name)))
    };
    if !is_member(name)? {
        // Renaming an account renames its memberships; a deleted one's UID may be
        // somebody else's, so that is only reported.
        return Ok(match accounts::by_uid(layout, *uid)? {
            Some(now) if now.name != *name && is_member(&now.name)? => format!(
                "kept: UID {uid} was {name} and is {now} now; if that is the same person, end it \
                 with sudo gpasswd --delete {now} {GROUP}",
                now = now.name
            ),
            _ => "gone".to_owned(),
        });
    }
    if accounts::by_name(layout, name)?.is_some_and(|found| found.uid != *uid) {
        return Ok(format!(
            "kept: {name} is another account than UID {uid}, which the helper added"
        ));
    }
    remove(layout, name)?;
    Ok("removed".to_owned())
}

pub fn remove(layout: &Layout, name: &str) -> Result<()> {
    tools::must(layout, Tool::Gpasswd, &["--delete", name, GROUP])?;
    if package_group(layout)?.members.iter().any(|m| m == name) {
        return Err(Refusal::Internal.because(format!("{name} is still a member of {GROUP}")));
    }
    Ok(())
}
