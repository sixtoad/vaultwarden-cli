//! The verbs (§6.3). Every mutating verb runs under the helper's lock, for the
//! receipt's operator.

mod create;
mod disable;
mod prepare;
mod status;
mod uninstall;

pub use status::status;

use crate::accounts::{self, Account};
use crate::files;
use crate::layout::{LOCK, Layout, NOLOGIN, home};
use crate::names::{account, gecos};
use crate::operator::Operator;
use crate::receipt::{Agent, Receipt};
use crate::refusal::{Refusal, Result};
use crate::request::Request;
use serde_json::Value;

/// A verb's JSON result, and whether it did everything asked (`uninstall` may not).
#[derive(Debug)]
pub struct Outcome {
    pub result: Value,
    pub complete: bool,
}

impl Outcome {
    const fn done(result: Value) -> Self {
        Self {
            result,
            complete: true,
        }
    }
}

pub fn run(layout: &Layout, operator: &Operator, request: &Request) -> Result<Outcome> {
    let _lock = files::lock(layout, LOCK)?;
    let receipt = Receipt::read(layout)?;
    if let Some(receipt) = &receipt {
        receipt.require_operator(operator)?;
    }
    match (request, receipt) {
        (Request::Prepare, receipt) => prepare::run(layout, operator, receipt),
        (_, None) => Err(not_prepared()),
        (Request::Create { name }, Some(receipt)) => create::run(layout, receipt, name),
        (Request::Disable { name }, Some(receipt)) => disable::run(layout, receipt, name),
        (Request::Uninstall { remove_accounts }, Some(receipt)) => {
            uninstall::run(layout, receipt, *remove_accounts)
        }
    }
}

fn not_prepared() -> crate::refusal::Error {
    Refusal::NotInstalled.because("agents.prepare has not completed on this computer")
}

/// The account of a recorded agent, if it is still exactly the one the helper made:
/// the recorded name, UID and GID, and the home, shell and description it writes.
/// None when there is no such account.
fn own_account(layout: &Layout, agent: &Agent) -> Result<Option<Account>> {
    let Some(found) = accounts::by_name(layout, &account(&agent.name))? else {
        return Ok(None);
    };
    let ids = agent.uid.is_none_or(|uid| uid == found.uid)
        && agent.gid.is_none_or(|gid| gid == found.gid);
    if ids && is_helper_account(&found, &agent.name) {
        return Ok(Some(found));
    }
    Err(Refusal::Tampered.because(format!(
        "the account {} is not the one the helper created",
        found.name
    )))
}

fn is_helper_account(found: &Account, agent: &str) -> bool {
    found.uid != 0
        && found.gid != 0
        && found.home == home(agent)
        && found.shell == NOLOGIN
        && found.gecos == gecos(agent)
}
