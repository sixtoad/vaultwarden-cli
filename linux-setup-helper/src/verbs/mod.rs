//! The verbs (§6.3). Every mutating verb runs under the helper's lock, for the
//! receipt's operator or, to take access away, for an administrator.

mod create;
mod disable;
mod membership;
mod prepare;
mod removal;
mod standing;
mod status;
mod uninstall;

pub use status::status;

use crate::dropins;
use crate::files;
use crate::layout::{LOCK, Layout};
use crate::operator::Operator;
use crate::receipt::Receipt;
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

/// `operator` is None for an administrator under sudo, whom `agent.disable` and `uninstall`
/// accept whoever the operator is (`Verb::any_administrator`).
pub fn run(layout: &Layout, operator: Option<&Operator>, request: &Request) -> Result<Outcome> {
    let _lock = files::lock(layout, LOCK)?;
    let receipt = Receipt::read(layout)?;
    if let (Request::Prepare, Some(operator)) = (request, operator) {
        return prepare::run(layout, operator, receipt);
    }
    let receipt = receipt.ok_or_else(|| not_prepared(layout))?;
    if let Some(operator) = operator {
        receipt.require_operator(operator)?;
    }
    match (request, operator) {
        (Request::Create { name }, Some(_)) => create::run(layout, receipt, name),
        (Request::Disable { name }, _) => disable::run(layout, receipt, name),
        (Request::Uninstall { remove_accounts }, _) => {
            uninstall::run(layout, receipt, *remove_accounts)
        }
        (Request::Prepare | Request::Create { .. }, _) => {
            Err(Refusal::OperatorMismatch.because("this verb needs an operator"))
        }
    }
}

fn not_prepared(layout: &Layout) -> crate::refusal::Error {
    let error = Refusal::NotInstalled.because("agents.prepare has not completed on this computer");
    match dropins::without_receipt(layout) {
        left if left.is_empty() || !matches!(Receipt::read(layout), Ok(None)) => error,
        left => error.adding(&dropins::lost_receipt(&left)),
    }
}
